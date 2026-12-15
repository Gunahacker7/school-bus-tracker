/*
 * bussafe_monitor.c — BusSafe QNX safety-monitor service
 *
 * QNX 8.0 native service implementing the boarding-safety core of the
 * School Bus Tracker (QNX edition, "BusSafe QNX"):
 *
 *   - route session lifecycle (STARTROUTE / ENDROUTE)
 *   - per-student state tracking: EXPECTED -> ONBOARD -> ALIGHTED,
 *     plus ABSENT (marked absent: excluded from the NEVER_BOARDED sweep)
 *   - alert generation at ENDROUTE:
 *       ALERT STILL_ONBOARD  <id>  student boarded but never alighted
 *       ALERT NEVER_BOARDED  <id>  expected student never boarded
 *
 * Interface: line-based TCP, port 4570 (BUSSAFE_PORT env override).
 * One command per line, LF or CRLF terminated. One reply block per command:
 * every reply ends with a line containing only "." so clients can frame
 * multi-line replies (STATUS, ENDROUTE) reliably.
 *
 * Persistence (v1.1): session state is saved to a state file on every
 * state-changing event and reloaded at startup, so a mid-route service
 * restart recovers the route, the roster and every student's state
 * exactly. Default path /data/var/bussafe/state (BUSSAFE_STATE env or
 * argv[2] override). Writes are atomic (temp file + rename); a missing
 * or corrupt state file never prevents startup — the service logs the
 * problem and starts fresh.
 *
 * Commands:
 *   AUTH <secret>             -> OK AUTHENTICATED (required first when
 *                                BUSSAFE_SECRET is set; wrong secret closes)
 *   PING                      -> OK PONG
 *   STARTROUTE <route_id>     -> OK ROUTE_STARTED <route_id>
 *   ADDSTUDENT <student_id>   -> OK <state> <student_id>      (roster, pre-boarding;
 *                                re-adding an ABSENT student returns them to EXPECTED)
 *   MARKABSENT <student_id>   -> OK ABSENT <student_id>       (auto-registers if unknown;
 *                                rejected while ONBOARD/ALIGHTED)
 *   BOARD <student_id>        -> OK BOARDED <student_id>      (auto-registers if unknown)
 *   ALIGHT <student_id>       -> OK ALIGHTED <student_id>
 *   STATUS                    -> ROUTE/STUDENT/COUNT lines
 *   ENDROUTE                  -> OK ROUTE_ENDED <route_id> + ALERT lines (if any)
 *   QUIT                      -> OK BYE (closes this connection)
 *
 * Errors: ERR <CODE> <message>
 *
 * Multiple clients concurrently (select() loop, up to 16): commands are
 * still executed serially in one thread, so the shared route state needs
 * no locks and cannot race, but an idle/drip-feed client can no longer
 * lock every other client out. One active route at a time (one bus).
 * ENDROUTE is idempotent: the last sweep is persisted, and a retry after
 * a lost reply replays it (REPLAY 1) instead of ERR NO_ROUTE.
 * State persists across connections and service restarts (state file).
 * Every event and alert is also written to stdout (service log).
 *
 * Build (QNX SDP 8.0):
 *   qcc -V gcc_ntox86_64 -Wall -Wextra -o bussafe_monitor bussafe_monitor.c -lsocket
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define DEFAULT_PORT   4570
#define MAX_STUDENTS   512
#define ID_LEN         48
#define LINE_LEN       256

typedef enum { ST_EXPECTED = 0, ST_ONBOARD = 1, ST_ALIGHTED = 2, ST_ABSENT = 3 } student_state_t;

typedef struct {
    char id[ID_LEN];
    student_state_t state;
    time_t board_time;
    time_t alight_time;
} student_t;

static student_t g_students[MAX_STUDENTS];
static int       g_nstudents = 0;
static int       g_route_active = 0;
static char      g_route_id[ID_LEN] = "";
static int       g_alert_count = 0;   /* alerts raised this route */

/* Last completed sweep, persisted for ENDROUTE idempotency: if the
 * sweep reply is lost in transit, the client's retry replays these
 * exact alerts instead of getting ERR NO_ROUTE and losing them. */
typedef struct { char kind[20]; char id[ID_LEN]; } last_alert_t;
static last_alert_t g_last_alerts[MAX_STUDENTS];
static int          g_nlast_alerts = 0;
static char         g_last_route_id[ID_LEN] = "";

/* Optional shared secret (BUSSAFE_SECRET env). Empty = auth disabled
 * (reference/QEMU setup); set = AUTH required before any command. */
static char g_secret[129] = "";
static int g_state_dirty = 0;    /* last save failed: WARN stays sticky */
static int g_state_degraded = 0; /* corrupt state discarded at startup */

static volatile sig_atomic_t g_stop = 0;
static void on_signal(int sig) { (void)sig; g_stop = 1; }

/* ---- Persistence ---------------------------------------------------- */
#define STATE_MAGIC "BUSSAFE_STATE 1"
static char g_state_path[256] = "/data/var/bussafe/state";

static void ensure_state_dirs(void)
{
    /* mkdir each prefix of the state file's directory part (EEXIST ok). */
    char tmp[256];
    size_t i, len = strlen(g_state_path);
    if (len >= sizeof(tmp)) return;
    strcpy(tmp, g_state_path);
    for (i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            mkdir(tmp, 0700);
            tmp[i] = '/';
        }
    }
}

static const char *state_name(student_state_t s)
{
    switch (s) {
        case ST_ONBOARD:  return "ONBOARD";
        case ST_ALIGHTED: return "ALIGHTED";
        case ST_ABSENT:   return "ABSENT";
        default:          return "EXPECTED";
    }
}

/* IDs are echoed into logs, STATUS and the state file: restrict them to
 * a log/terminal-safe charset so an id can never inject ANSI escapes or
 * forge log/state lines. Bridge tokens already fit this set. */
static int valid_id(const char *id)
{
    size_t i, len = strlen(id);
    if (len == 0 || len >= ID_LEN || strcmp(id, "-") == 0 ||
        strcmp(id, ".") == 0 || strcmp(id, "..") == 0) return 0;
    for (i = 0; i < len; i++) {
        char c = id[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'))
            return 0;
    }
    return 1;
}

/* Strict whole-token integer parse for state records: sscanf %d on an
 * out-of-range value is undefined behaviour, so a crafted/corrupt state
 * file must never reach it. */
static int parse_ll(const char *tok, long long lo, long long hi, long long *out)
{
    char *end = NULL;
    long long v;
    errno = 0;
    v = strtoll(tok, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v < lo || v > hi) return 0;
    *out = v;
    return 1;
}

static student_t *find_student(const char *id)
{
    int i;
    for (i = 0; i < g_nstudents; i++)
        if (strcmp(g_students[i].id, id) == 0) return &g_students[i];
    return NULL;
}

static student_t *add_student(const char *id)
{
    student_t *s;
    if (g_nstudents >= MAX_STUDENTS) return NULL;
    s = &g_students[g_nstudents++];
    memset(s, 0, sizeof(*s));
    strncpy(s->id, id, ID_LEN - 1);
    s->state = ST_EXPECTED;
    return s;
}

static void log_event(const char *fmt, const char *a, const char *b)
{
    char ts[32];
    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", &tmv);
    if (b)      printf("[%s] %s %s %s\n", ts, fmt, a, b);
    else if (a) printf("[%s] %s %s\n", ts, fmt, a);
    else        printf("[%s] %s\n", ts, fmt);
    fflush(stdout);
}

/* Save the full session state atomically (temp file + rename), so a
 * crash mid-write can never leave a torn state file behind. Returns
 * 1 on success; a failed save is logged and surfaced to the client
 * as a WARN line, but never breaks the command path. */
static int save_state(void)
{
    char tmp_path[300];
    FILE *f;
    int i;
    ensure_state_dirs();
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", g_state_path);
    /* Predictable tmp path: never follow a pre-planted symlink (that
     * would truncate its target) and keep student ids owner-only. */
    unlink(tmp_path);
    {
        int tfd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
        f = (tfd >= 0) ? fdopen(tfd, "w") : NULL;
        if (!f && tfd >= 0) close(tfd);
    }
    if (!f) {
        log_event("STATE_SAVE_FAILED", g_state_path, NULL);
        g_state_dirty = 1;
        return 0;
    }
    fprintf(f, "%s\n", STATE_MAGIC);
    fprintf(f, "ROUTE_ACTIVE %d\n", g_route_active);
    fprintf(f, "ROUTE_ID %s\n", g_route_active ? g_route_id : "-");
    fprintf(f, "ALERTS %d\n", g_alert_count);
    for (i = 0; i < g_nstudents; i++) {
        fprintf(f, "STUDENT %s %d %lld %lld\n", g_students[i].id,
                (int)g_students[i].state,
                (long long)g_students[i].board_time,
                (long long)g_students[i].alight_time);
    }
    fprintf(f, "LAST_ROUTE %s\n", g_last_route_id[0] ? g_last_route_id : "-");
    for (i = 0; i < g_nlast_alerts; i++)
        fprintf(f, "LAST_ALERT %s %s\n", g_last_alerts[i].kind,
                g_last_alerts[i].id);
    fprintf(f, "END\n");
    /* fsync before rename + fsync the directory after, so a power cut
     * cannot resurrect the previous state file (or lose the new one). */
    if (ferror(f) || fflush(f) != 0 || fsync(fileno(f)) != 0) {
        fclose(f);
        log_event("STATE_SAVE_FAILED", g_state_path, NULL);
        g_state_dirty = 1;
        return 0;
    }
    if (fclose(f) != 0 || rename(tmp_path, g_state_path) != 0) {
        log_event("STATE_SAVE_FAILED", g_state_path, NULL);
        g_state_dirty = 1;
        return 0;
    }
    {
        char dir[256];
        char *slash;
        int dfd;
        strncpy(dir, g_state_path, sizeof(dir) - 1);
        dir[sizeof(dir) - 1] = '\0';
        slash = strrchr(dir, '/');
        if (slash && slash != dir) *slash = '\0';
        else if (slash) slash[1] = '\0';   /* state in "/": fsync "/" */
        dfd = open(slash ? dir : ".", O_RDONLY);
        if (dfd >= 0) { fsync(dfd); close(dfd); }
    }
    g_state_dirty = 0;
    g_state_degraded = 0;   /* fresh state persisted: no longer degraded */
    return 1;
}

/* Load state saved by a previous run. Missing file = fresh start;
 * corrupt file = log and start fresh (never crash on bad state). */
static void load_state(void)
{
    FILE *f = fopen(g_state_path, "r");
    char line[256];
    if (!f) {
        log_event("STATE_LOAD_NONE", g_state_path, NULL);
        return;
    }
    if (!fgets(line, sizeof(line), f)) {
        fclose(f);
        g_state_degraded = 1;
        log_event("STATE_LOAD_BAD_HEADER", g_state_path, NULL);
        return;
    }
    if (strlen(line) == sizeof(line) - 1 &&
        line[sizeof(line) - 2] != '\n' && !feof(f)) {
        fclose(f);
        g_state_degraded = 1;
        log_event("STATE_LOAD_BAD_HEADER", g_state_path, NULL);
        return;
    }
    line[strcspn(line, "\r\n")] = '\0';
    if (strcmp(line, STATE_MAGIC) != 0) {
        fclose(f);
        g_state_degraded = 1;
        log_event("STATE_LOAD_BAD_HEADER", g_state_path, NULL);
        return;
    }
    g_nstudents = 0;
    g_route_active = 0;
    g_route_id[0] = '\0';
    g_alert_count = 0;
    g_nlast_alerts = 0;
    g_last_route_id[0] = '\0';
    {
    int saw_end = 0;
    int bad = 0;
    int seen_active = 0, seen_route_id = 0, seen_alerts = 0;
    int seen_last_route = 0;
    while (fgets(line, sizeof(line), f)) {
        char id[ID_LEN];
        long long st_ll, bt, at;
        int st;
        /* No legitimate record approaches the buffer size; an overlong
         * line would be split by fgets and its tail could be mistaken
         * for a fresh record. Treat it as corrupt. */
        if (strlen(line) == sizeof(line) - 1 &&
            line[sizeof(line) - 2] != '\n' && !feof(f)) { bad = 1; break; }
        student_t *s;
        /* A recognised record that does not parse cleanly means the
         * file is corrupt: discarding the whole state (loudly) is
         * safer than silently dropping that student from the roster
         * while trusting the rest -- a partial roster can lose a
         * child from the safety sweep. Unknown lines stay ignored
         * for forward compatibility. */
        if (strncmp(line, "ROUTE_ACTIVE ", 13) == 0) {
            char extra_c, tok[32];
            long long v;
            if (seen_active ||
                sscanf(line, "ROUTE_ACTIVE %31s %c", tok, &extra_c) != 1 ||
                !parse_ll(tok, 0, 1, &v)) { bad = 1; break; }
            g_route_active = (int)v;
            seen_active = 1;
            continue;
        }
        if (strncmp(line, "ROUTE_ID ", 9) == 0) {
            char extra_c;
            if (seen_route_id ||
                sscanf(line, "ROUTE_ID %47s %c", id, &extra_c) != 1 ||
                (strcmp(id, "-") != 0 && !valid_id(id))) { bad = 1; break; }
            seen_route_id = 1;
            if (strcmp(id, "-") != 0)
                snprintf(g_route_id, ID_LEN, "%s", id);
            continue;
        }
        if (strncmp(line, "ALERTS ", 7) == 0) {
            char extra_c, tok[32];
            long long v;
            if (seen_alerts ||
                sscanf(line, "ALERTS %31s %c", tok, &extra_c) != 1 ||
                !parse_ll(tok, 0, MAX_STUDENTS, &v)) { bad = 1; break; }
            g_alert_count = (int)v;
            seen_alerts = 1;
            continue;
        }
        if (strncmp(line, "LAST_ROUTE ", 11) == 0) {
            char extra_c;
            if (seen_last_route ||
                sscanf(line, "LAST_ROUTE %47s %c", id, &extra_c) != 1 ||
                (strcmp(id, "-") != 0 && !valid_id(id))) { bad = 1; break; }
            seen_last_route = 1;
            if (strcmp(id, "-") != 0)
                snprintf(g_last_route_id, ID_LEN, "%s", id);
            continue;
        }
        if (strncmp(line, "LAST_ALERT ", 11) == 0) {
            char extra_c, kind[20];
            int j, dup = 0;
            if (sscanf(line, "LAST_ALERT %19s %47s %c",
                       kind, id, &extra_c) != 2 ||
                (strcmp(kind, "STILL_ONBOARD") != 0 &&
                 strcmp(kind, "NEVER_BOARDED") != 0) ||
                !valid_id(id) || g_nlast_alerts >= MAX_STUDENTS)
                { bad = 1; break; }
            for (j = 0; j < g_nlast_alerts; j++)
                if (strcmp(g_last_alerts[j].id, id) == 0) dup = 1;
            if (dup) { bad = 1; break; }
            snprintf(g_last_alerts[g_nlast_alerts].kind, 20, "%s", kind);
            snprintf(g_last_alerts[g_nlast_alerts].id, ID_LEN, "%.47s", id);
            g_nlast_alerts++;
            continue;
        }
        line[strcspn(line, "\r\n")] = '\0';
        if (strcmp(line, "END") == 0) { saw_end = 1; break; }
        if (strncmp(line, "STUDENT ", 8) == 0) {
            char extra_c, st_tok[16], bt_tok[32], at_tok[32];
            if (sscanf(line, "STUDENT %47s %15s %31s %31s %c",
                       id, st_tok, bt_tok, at_tok, &extra_c) != 4 ||
                !parse_ll(st_tok, 0, 3, &st_ll) ||
                !parse_ll(bt_tok, 0, 4102444800LL, &bt) ||
                !parse_ll(at_tok, 0, 4102444800LL, &at) ||
                !valid_id(id) ||
                (at != 0 && at < bt) ||
                ((st_ll == ST_EXPECTED || st_ll == ST_ABSENT) && (bt != 0 || at != 0)) ||
                (st_ll == ST_ONBOARD && (bt == 0 || at != 0)) ||
                (st_ll == ST_ALIGHTED && bt == 0) ||
                find_student(id)) { bad = 1; break; }
            st = (int)st_ll;
            s = add_student(id);
            if (!s) { bad = 1; break; }
            s->state = (student_state_t)st;
            s->board_time = (time_t)bt;
            s->alight_time = (time_t)at;
        }
        /* unknown lines are ignored (forward-compatible) */
    }
    if (saw_end && !bad) {
        /* END must be the last record: trailing content means the file
         * was appended to / torn, not written by save_state(). */
        while (fgets(line, sizeof(line), f)) {
            size_t i;
            for (i = 0; line[i]; i++)
                if (line[i] != ' ' && line[i] != '\t' &&
                    line[i] != '\r' && line[i] != '\n') { bad = 1; break; }
            if (bad) break;
        }
    }
    fclose(f);
    /* All three singleton records are mandatory: a file missing them
     * (e.g. students with no route record) is corrupt, not a roster
     * to trust under an inactive route. */
    if (!seen_active || !seen_route_id || !seen_alerts) bad = 1;
    /* Last-sweep alerts without their route id cannot be replayed
     * safely (the client could not tell which route they belong to). */
    if (g_nlast_alerts > 0 && g_last_route_id[0] == '\0') bad = 1;
    if (bad || !saw_end) {
        /* Truncated state = partial roster = a child could vanish from
         * the safety sweep. Discard it all and start fresh, loudly. */
        g_nstudents = 0;
        g_route_active = 0;
        g_route_id[0] = '\0';
        g_alert_count = 0;
        g_nlast_alerts = 0;
        g_last_route_id[0] = '\0';
        g_state_degraded = 1;
        log_event(bad ? "STATE_LOAD_CORRUPT_DISCARDED"
                              : "STATE_LOAD_TRUNCATED_DISCARDED",
                      g_state_path, NULL);
        return;
    }
    }
    if (g_route_active && g_route_id[0] == '\0') {
        /* Active route with no id is corrupt: STATUS/ENDROUTE would
         * report a blank route. Discard rather than guess. */
        g_nstudents = 0; g_route_active = 0; g_alert_count = 0;
        g_nlast_alerts = 0; g_last_route_id[0] = '\0';
        g_state_degraded = 1;
        log_event("STATE_LOAD_BAD_ROUTE_DISCARDED", g_state_path, NULL);
        return;
    }
    if (!g_route_active) {
        /* An inactive state can only be the ENDROUTE save taken before
         * the roster-clearing save; if the service died between them,
         * resurrecting that roster would show an ended route's students
         * as current. The sweep was already persisted as ended. */
        g_route_id[0] = '\0';
        g_nstudents = 0;
        g_alert_count = 0;
    }
    g_route_id[ID_LEN - 1] = '\0';
    log_event("STATE_LOADED", g_state_path, NULL);
    printf("restored: route=%s active=%d students=%d alerts=%d\n",
           g_route_active ? g_route_id : "NONE", g_route_active,
           g_nstudents, g_alert_count);
    fflush(stdout);
}

/* Overall deadline for one reply block: SO_SNDTIMEO alone bounds each
 * send() call, so a stuck reader could hold the single-threaded loop
 * for 5 s x ~515 STATUS lines. Cap the whole block at 5 s. */
static struct timespec g_send_deadline;
static void send_deadline_reset(void)
{
    clock_gettime(CLOCK_MONOTONIC, &g_send_deadline);
    g_send_deadline.tv_sec += 5;
}
/* Send a reply block: lines..., then "." terminator. send() may write
 * partially, so loop until the whole line is out (or the peer is gone). */
static void send_all(int fd, const char *buf, size_t len)
{
    while (len > 0) {
        struct timespec now;
        struct timeval tv;
        long remain_ms;
        ssize_t w;
        clock_gettime(CLOCK_MONOTONIC, &now);
        remain_ms = (g_send_deadline.tv_sec - now.tv_sec) * 1000L
                  + (g_send_deadline.tv_nsec - now.tv_nsec) / 1000000L;
        if (remain_ms <= 0) return;   /* block deadline: drop reply */
        tv.tv_sec = remain_ms / 1000;
        tv.tv_usec = (remain_ms % 1000) * 1000;
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        w = send(fd, buf, len, 0);
        if (w == 0) return;   /* never spin on a zero-length write */
        if (w < 0) {
            if (errno == EINTR && !g_stop) continue;
            return;
        }
        buf += w;
        len -= (size_t)w;
    }
}
static void reply_begin(int fd) { (void)fd; }
static void reply_line(int fd, const char *line)
{
    char buf[LINE_LEN + 2];
    int n = snprintf(buf, sizeof(buf), "%s\n", line);
    if (n > 0) send_all(fd, buf, (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1);
}
static void reply_end(int fd) { send_all(fd, ".\n", 2); }
static void reply1(int fd, const char *line) { reply_line(fd, line); reply_end(fd); }
/* State-changing reply: a failed persistence save must be visible to
 * the client, not only in the service log -- otherwise the client
 * believes a safety event is crash-safe when it is not. */
static void reply1_saved(int fd, const char *line, int saved)
{
    reply_line(fd, line);
    if (!saved || g_state_dirty) reply_line(fd, "WARN STATE_NOT_PERSISTED");
    reply_end(fd);
}

/* Constant-time secret comparison: a byte-wise early-exit compare
 * would leak the secret prefix through reply timing. */
static int secret_matches(const char *given)
{
    size_t i, gl = strlen(given), sl = strlen(g_secret);
    unsigned int diff = (unsigned int)(gl ^ sl);
    size_t max = gl > sl ? gl : sl;
    for (i = 0; i < max; i++) {
        unsigned char a = i < gl ? (unsigned char)given[i] : 0;
        unsigned char b = i < sl ? (unsigned char)g_secret[i] : 0;
        diff |= (unsigned int)(a ^ b);
    }
    return diff == 0;
}

/* Returns 1 if the connection should close (QUIT / failed AUTH).
 * *authed is per-connection state owned by the accept loop. */
static int handle_command(int fd, char *line, int *authed,
                          const char *peer_ip)
{
    char cmd[32] = "", arg[160] = "", extra[32] = "";
    char out[LINE_LEN];
    int n;
    send_deadline_reset();
    n = sscanf(line, "%31s %159s %31s", cmd, arg, extra);
    if (n <= 0) { reply1(fd, "ERR EMPTY empty command"); return 0; }
    /* Strict arity: trailing tokens must never be silently ignored --
     * "ENDROUTE later" or "BOARD STU001 GARBAGE" is malformed input,
     * not a safety command to execute. */
    if (n >= 3 && (strcasecmp(cmd, "AUTH") == 0 ||
                   strcasecmp(cmd, "PING") == 0 ||
                   strcasecmp(cmd, "STARTROUTE") == 0 ||
                   strcasecmp(cmd, "ADDSTUDENT") == 0 ||
                   strcasecmp(cmd, "MARKABSENT") == 0 ||
                   strcasecmp(cmd, "BOARD") == 0 ||
                   strcasecmp(cmd, "ALIGHT") == 0 ||
                   strcasecmp(cmd, "STATUS") == 0 ||
                   strcasecmp(cmd, "ENDROUTE") == 0 ||
                   strcasecmp(cmd, "QUIT") == 0)) {
        reply1(fd, "ERR BADARG unexpected extra argument");
        return 0;
    }
    if (n == 2 && (strcasecmp(cmd, "PING") == 0 ||
                   strcasecmp(cmd, "STATUS") == 0 ||
                   strcasecmp(cmd, "ENDROUTE") == 0 ||
                   strcasecmp(cmd, "QUIT") == 0)) {
        reply1(fd, "ERR BADARG command takes no argument");
        return 0;
    }
    /* Never silently truncate an id: two different students sharing a
     * 47-char prefix would collapse into one record and one child
     * would vanish from the safety sweep. "-" is the state file's
     * "no route" sentinel, so it is not a valid id either. */
    if (n >= 2 && !valid_id(arg) &&
        (strcasecmp(cmd, "STARTROUTE") == 0 ||
         strcasecmp(cmd, "ADDSTUDENT") == 0 ||
                   strcasecmp(cmd, "MARKABSENT") == 0 ||
         strcasecmp(cmd, "BOARD") == 0 ||
         strcasecmp(cmd, "ALIGHT") == 0)) {
        reply1(fd, "ERR BADARG id too long, reserved or bad charset");
        return 0;
    }

    if (strcasecmp(cmd, "AUTH") == 0) {
        if (n < 2) { reply1(fd, "ERR BADARG AUTH needs a secret"); return 0; }
        if (g_secret[0] && !secret_matches(arg)) {
            /* Close on failure: one guess per connection, and the
             * secret itself is never logged or echoed. */
            log_event("AUTH_FAILED", peer_ip ? peer_ip : "?", NULL);
            reply1(fd, "ERR AUTH_FAILED authentication failed");
            return 1;
        }
        *authed = 1;
        reply1(fd, "OK AUTHENTICATED");
        return 0;
    }
    if (g_secret[0] && !*authed &&
        strcasecmp(cmd, "QUIT") != 0) {
        reply1(fd, "ERR AUTH_REQUIRED AUTH first");
        return 0;
    }

    if (strcasecmp(cmd, "PING") == 0) {
        reply1(fd, "OK PONG");
    }
    else if (strcasecmp(cmd, "STARTROUTE") == 0) {
        if (n < 2) { reply1(fd, "ERR BADARG STARTROUTE needs a route id"); return 0; }
        if (g_route_active) { reply1(fd, "ERR ROUTE_ACTIVE a route is already active; ENDROUTE first"); return 0; }
        /* New route: clear previous session state, including the
         * replayable last sweep (a retry now belongs to this route). */
        g_nstudents = 0;
        g_alert_count = 0;
        g_nlast_alerts = 0;
        g_last_route_id[0] = '\0';
        strncpy(g_route_id, arg, ID_LEN - 1);
        g_route_id[ID_LEN - 1] = '\0';
        g_route_active = 1;
        {
            int saved = save_state();
            log_event("ROUTE_START", g_route_id, NULL);
            snprintf(out, sizeof(out), "OK ROUTE_STARTED %s", g_route_id);
            reply1_saved(fd, out, saved);
        }
    }
    else if (strcasecmp(cmd, "ADDSTUDENT") == 0) {
        student_t *s;
        int saved = 1;
        if (n < 2) { reply1(fd, "ERR BADARG ADDSTUDENT needs a student id"); return 0; }
        if (!g_route_active) { reply1(fd, "ERR NO_ROUTE no active route; STARTROUTE first"); return 0; }
        s = find_student(arg);
        if (!s) {
            s = add_student(arg);
            if (s) saved = save_state();
        } else if (s->state == ST_ABSENT) {
            /* Re-adding an absent student means they are expected
             * again (absent -> waiting in the tracker). */
            s->state = ST_EXPECTED;
            saved = save_state();
        }
        if (!s) { reply1(fd, "ERR FULL student table full"); return 0; }
        log_event(state_name(s->state), s->id, NULL);
        snprintf(out, sizeof(out), "OK %s %s", state_name(s->state), s->id);
        reply1_saved(fd, out, saved);
    }
    else if (strcasecmp(cmd, "MARKABSENT") == 0) {
        student_t *s;
        int saved = 1;
        if (n < 2) { reply1(fd, "ERR BADARG MARKABSENT needs a student id"); return 0; }
        if (!g_route_active) { reply1(fd, "ERR NO_ROUTE no active route; STARTROUTE first"); return 0; }
        s = find_student(arg);
        if (!s) s = add_student(arg);   /* absent before roster sync */
        if (!s) { reply1(fd, "ERR FULL student table full"); return 0; }
        if (s->state == ST_ONBOARD) {
            snprintf(out, sizeof(out), "ERR ALREADY_ONBOARD %s", s->id);
            reply1_saved(fd, out, !g_state_dirty);
            return 0;
        }
        if (s->state == ST_ALIGHTED) {
            snprintf(out, sizeof(out), "ERR ALREADY_ALIGHTED %s", s->id);
            reply1(fd, out);
            return 0;
        }
        if (s->state != ST_ABSENT) {
            s->state = ST_ABSENT;
            saved = save_state();
        }
        log_event("ABSENT", s->id, NULL);
        snprintf(out, sizeof(out), "OK ABSENT %s", s->id);
        reply1_saved(fd, out, saved);
    }
    else if (strcasecmp(cmd, "BOARD") == 0) {
        student_t *s;
        if (n < 2) { reply1(fd, "ERR BADARG BOARD needs a student id"); return 0; }
        if (!g_route_active) { reply1(fd, "ERR NO_ROUTE no active route; STARTROUTE first"); return 0; }
        s = find_student(arg);
        if (!s) s = add_student(arg);   /* walk-on: auto-register */
        if (!s) { reply1(fd, "ERR FULL student table full"); return 0; }
        if (s->state == ST_ONBOARD) {
            snprintf(out, sizeof(out), "ERR ALREADY_ONBOARD %s", s->id);
            reply1_saved(fd, out, !g_state_dirty);
            return 0;
        }
        s->state = ST_ONBOARD;
        s->board_time = time(NULL);
        if (s->board_time <= 0) s->board_time = 1;  /* unset RTC / clock error */
        s->alight_time = 0;   /* re-boarding clears the old alight */
        {
            int saved = save_state();
            log_event("BOARDED", s->id, NULL);
            snprintf(out, sizeof(out), "OK BOARDED %s", s->id);
            reply1_saved(fd, out, saved);
        }
    }
    else if (strcasecmp(cmd, "ALIGHT") == 0) {
        student_t *s;
        if (n < 2) { reply1(fd, "ERR BADARG ALIGHT needs a student id"); return 0; }
        if (!g_route_active) { reply1(fd, "ERR NO_ROUTE no active route; STARTROUTE first"); return 0; }
        s = find_student(arg);
        if (!s) {
            snprintf(out, sizeof(out), "ERR UNKNOWN_STUDENT %s", arg);
            reply1(fd, out);
            return 0;
        }
        if (s->state != ST_ONBOARD) {
            snprintf(out, sizeof(out), "ERR NOT_ONBOARD %s", s->id);
            reply1_saved(fd, out, !g_state_dirty);
            return 0;
        }
        s->state = ST_ALIGHTED;
        s->alight_time = time(NULL);
        /* A wall-clock step backwards (NTP) between BOARD and ALIGHT
         * must not write alight<board, which load_state would discard
         * as corrupt -- losing the whole route on restart. */
        if (s->alight_time < s->board_time) s->alight_time = s->board_time;
        {
            int saved = save_state();
            log_event("ALIGHTED", s->id, NULL);
            snprintf(out, sizeof(out), "OK ALIGHTED %s", s->id);
            reply1_saved(fd, out, saved);
        }
    }
    else if (strcasecmp(cmd, "STATUS") == 0) {
        int i, n_on = 0, n_al = 0, n_ex = 0, n_ab = 0;
        for (i = 0; i < g_nstudents; i++) {
            if (g_students[i].state == ST_ONBOARD) n_on++;
            else if (g_students[i].state == ST_ALIGHTED) n_al++;
            else if (g_students[i].state == ST_ABSENT) n_ab++;
            else n_ex++;
        }
        reply_begin(fd);
        if (g_route_active) {
            snprintf(out, sizeof(out), "ROUTE %s ACTIVE", g_route_id);
        } else {
            snprintf(out, sizeof(out), "ROUTE NONE INACTIVE");
        }
        reply_line(fd, out);
        snprintf(out, sizeof(out),
                 "COUNT TOTAL %d ONBOARD %d ALIGHTED %d EXPECTED %d ABSENT %d",
                 g_nstudents, n_on, n_al, n_ex, n_ab);
        reply_line(fd, out);
        if (g_state_degraded)
            reply_line(fd, "DEGRADED STATE_CORRUPT_DISCARDED");
        if (g_state_dirty)
            reply_line(fd, "WARN STATE_NOT_PERSISTED");
        for (i = 0; i < g_nstudents; i++) {
            snprintf(out, sizeof(out), "STUDENT %.47s %s",
                     g_students[i].id, state_name(g_students[i].state));
            reply_line(fd, out);
        }
        reply_end(fd);
    }
    else if (strcasecmp(cmd, "ENDROUTE") == 0) {
        int i;
        char ended_id[ID_LEN];
        if (!g_route_active) {
            /* Idempotent retry: the sweep already ran and its reply
             * may have been lost. Replay the persisted sweep exactly;
             * REPLAY 1 marks it so logs/clients can tell. With no
             * completed sweep there is genuinely no route to end. */
            if (g_last_route_id[0] == '\0') {
                reply1(fd, "ERR NO_ROUTE no active route");
                return 0;
            }
            reply_begin(fd);
            snprintf(out, sizeof(out), "OK ROUTE_ENDED %s", g_last_route_id);
            reply_line(fd, out);
            for (i = 0; i < g_nlast_alerts; i++) {
                snprintf(out, sizeof(out), "ALERT %.19s %.47s",
                         g_last_alerts[i].kind, g_last_alerts[i].id);
                reply_line(fd, out);
            }
            snprintf(out, sizeof(out), "ALERTS %d", g_nlast_alerts);
            reply_line(fd, out);
            reply_line(fd, "REPLAY 1");
            if (g_state_dirty) reply_line(fd, "WARN STATE_NOT_PERSISTED");
            reply_end(fd);
            log_event("ROUTE_END_REPLAY", g_last_route_id, NULL);
            return 0;
        }
        snprintf(ended_id, sizeof(ended_id), "%s", g_route_id);
        /* Build the replayable sweep record first, persist the ended
         * state, THEN reply: replying before save_state() meant a
         * crash in between resurrected the active route on restart
         * and re-fired alerts; persisting the sweep itself means a
         * lost reply can be replayed verbatim after any restart. */
        g_nlast_alerts = 0;
        snprintf(g_last_route_id, ID_LEN, "%s", ended_id);
        for (i = 0; i < g_nstudents; i++) {
            const char *kind = NULL;
            if (g_students[i].state == ST_ONBOARD) kind = "STILL_ONBOARD";
            else if (g_students[i].state == ST_EXPECTED) kind = "NEVER_BOARDED";
            if (kind && g_nlast_alerts < MAX_STUDENTS) {
                snprintf(g_last_alerts[g_nlast_alerts].kind, 20, "%s", kind);
                snprintf(g_last_alerts[g_nlast_alerts].id, ID_LEN, "%.47s",
                         g_students[i].id);
                g_nlast_alerts++;
            }
        }
        g_alert_count = g_nlast_alerts;
        g_route_active = 0;
        g_route_id[0] = '\0';
        {
            int saved = save_state();
        reply_begin(fd);
        snprintf(out, sizeof(out), "OK ROUTE_ENDED %s", ended_id);
        reply_line(fd, out);
        for (i = 0; i < g_nlast_alerts; i++) {
            snprintf(out, sizeof(out), "ALERT %.19s %.47s",
                     g_last_alerts[i].kind, g_last_alerts[i].id);
            reply_line(fd, out);
            {
                char what[40];
                snprintf(what, sizeof(what), "ALERT %.19s", g_last_alerts[i].kind);
                log_event(what, g_last_alerts[i].id, ended_id);
            }
        }
        snprintf(out, sizeof(out), "ALERTS %d", g_nlast_alerts);
        reply_line(fd, out);
        /* The sweep is delivered: clear the ended roster so STATUS
         * never lists a finished route's students as if current.
         * The last-sweep record stays for idempotent retry.
         * (Persisted again before the terminator, so a restart
         * cannot resurrect the stale roster either.) */
        g_nstudents = 0;
        g_alert_count = 0;
        if (!save_state()) saved = 0;
        if (!saved || g_state_dirty) reply_line(fd, "WARN STATE_NOT_PERSISTED");
        reply_end(fd);
        }
        log_event("ROUTE_END", ended_id, NULL);
    }
    else if (strcasecmp(cmd, "QUIT") == 0) {
        reply1(fd, "OK BYE");
        return 1;   /* caller closes the connection */
    }
    else {
        snprintf(out, sizeof(out), "ERR UNKNOWN_COMMAND %s", cmd);
        reply1(fd, out);
    }
    return 0;
}

int main(int argc, char **argv)
{
    int port = DEFAULT_PORT;
    const char *env_port = getenv("BUSSAFE_PORT");
    const char *env_state = getenv("BUSSAFE_STATE");
    int listen_fd, client_fd;
    struct sockaddr_in addr;
    int opt = 1;

    {
        /* Strict port parse: atoi("4570junk") silently accepting a
         * typo'd port would listen somewhere unexpected. */
        const char *ps = (argc > 1) ? argv[1] : env_port;
        if (ps && ps[0]) {
            char *end = NULL;
            long v = strtol(ps, &end, 10);
            if (!end || *end != '\0' || v < 1 || v > 65535) {
                fprintf(stderr, "invalid port: %s\n", ps);
                return 1;
            }
            port = (int)v;
        }
    }
    {
        const char *sp = (argc > 2 && argv[2][0]) ? argv[2] : env_state;
        if (sp && sp[0]) {
            if (strlen(sp) >= sizeof(g_state_path)) {
                fprintf(stderr, "state path too long\n");
                return 1;
            }
            strcpy(g_state_path, sp);
        }
    }

    {
        /* Optional shared secret. Unset = auth disabled (reference
         * setup). Set = 8-128 printable non-space chars, AUTH required
         * before any command. Never echo the value in errors/logs. */
        const char *sec = getenv("BUSSAFE_SECRET");
        if (sec && sec[0]) {
            size_t i, len = strlen(sec);
            int ok = (len >= 8 && len < sizeof(g_secret));
            for (i = 0; ok && i < len; i++)
                if ((unsigned char)sec[i] < 0x21 ||
                    (unsigned char)sec[i] > 0x7e) ok = 0;
            if (!ok) {
                fprintf(stderr, "invalid BUSSAFE_SECRET "
                                "(need 8-128 printable non-space chars)\n");
                return 1;
            }
            strcpy(g_secret, sec);
        }
    }

    /* sigaction WITHOUT SA_RESTART: a plain signal() handler lets the
     * kernel restart accept()/recv(), so SIGTERM would never stop a
     * monitor that is waiting for (or holding) a client. */
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_signal;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;
        sigaction(SIGINT, &sa, NULL);
        sigaction(SIGTERM, &sa, NULL);
    }
    signal(SIGPIPE, SIG_IGN);

    listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) { perror("socket"); return 1; }
    if (listen_fd >= FD_SETSIZE) {
        /* FD_SET past FD_SETSIZE is memory corruption, not an error. */
        fprintf(stderr, "listen fd %d >= FD_SETSIZE\n", listen_fd);
        close(listen_fd);
        return 1;
    }
    setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    /* Default all interfaces (QEMU hostfwd reaches the guest IP);
     * BUSSAFE_BIND=127.0.0.1 restricts the protocol
     * to loopback for non-QEMU deployments. */
    {
        const char *bind_ip = getenv("BUSSAFE_BIND");
        if (bind_ip && bind_ip[0]) {
            if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1) {
                fprintf(stderr, "invalid BUSSAFE_BIND: %s\n", bind_ip);
                return 1;
            }
        } else {
            addr.sin_addr.s_addr = INADDR_ANY;
        }
    }
    addr.sin_port = htons((unsigned short)port);

    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); return 1;
    }
    if (listen(listen_fd, 16) < 0) { perror("listen"); return 1; }

    load_state();
    log_event("BUSSAFE_MONITOR_START", NULL, NULL);
    printf("bussafe_monitor listening on port %d (state file: %s)\n",
           port, g_state_path);
    fflush(stdout);

    /* Multi-client select() loop: up to MAX_CLIENTS connections at
     * once, commands executed serially in this one thread. State
     * therefore needs no locks and cannot race, while an idle or
     * drip-feed client only occupies its own slot -- it can no
     * longer lock every other client out (the old sequential loop's
     * head-of-line flaw). Per-client caps: 120 s total life, 30 s
     * idle, 10 s to AUTH when a secret is set (monotonic clock, so a
     * wall-clock jump cannot extend or instantly kill a cap). */
    {
#define MAX_CLIENTS 16
        typedef struct {
            int fd;
            char ip[16];
            char line[LINE_LEN];
            int pos, overflow, bad, authed;
            struct timespec start, last;
        } client_t;
        client_t clients[MAX_CLIENTS];
        int i;
        for (i = 0; i < MAX_CLIENTS; i++) clients[i].fd = -1;

        while (!g_stop) {
            fd_set rfds;
            struct timeval tv;
            int maxfd = listen_fd, ready;
            struct timespec now_ts;
            FD_ZERO(&rfds);
            FD_SET(listen_fd, &rfds);
            for (i = 0; i < MAX_CLIENTS; i++) {
                if (clients[i].fd >= FD_SETSIZE) {
                    close(clients[i].fd);
                    clients[i].fd = -1;
                }
                if (clients[i].fd >= 0) {
                    FD_SET(clients[i].fd, &rfds);
                    if (clients[i].fd > maxfd) maxfd = clients[i].fd;
                }
            }
            tv.tv_sec = 1;
            tv.tv_usec = 0;
            ready = select(maxfd + 1, &rfds, NULL, NULL, &tv);
            clock_gettime(CLOCK_MONOTONIC, &now_ts);
            if (ready < 0) {
                if (errno == EINTR) continue;   /* g_stop checked by loop */
                perror("select");
                sleep(1);   /* never busy-spin on a persistent error */
                continue;
            }
            if (FD_ISSET(listen_fd, &rfds)) {
                struct sockaddr_in caddr;
                socklen_t clen = sizeof(caddr);
                client_fd = accept(listen_fd, (struct sockaddr *)&caddr, &clen);
                if (client_fd < 0) {
                    if (errno != EINTR) { perror("accept"); sleep(1); }
                } else if (client_fd >= FD_SETSIZE) {
                    log_event("CLIENT_REJECT_FD_TOO_LARGE",
                              inet_ntoa(caddr.sin_addr), NULL);
                    close(client_fd);
                } else {
                    int slot = -1;
                    for (i = 0; i < MAX_CLIENTS; i++)
                        if (clients[i].fd < 0) { slot = i; break; }
                    if (slot < 0) {
                        log_event("CLIENT_REJECT_FULL",
                                  inet_ntoa(caddr.sin_addr), NULL);
                        close(client_fd);
                    } else {
                        struct timeval stv;
                        stv.tv_sec = 5;   /* a stuck reader must not hold
                                             the loop: bound every send */
                        stv.tv_usec = 0;
                        setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO,
                                   &stv, sizeof(stv));
                        memset(&clients[slot], 0, sizeof(clients[slot]));
                        clients[slot].fd = client_fd;
                        snprintf(clients[slot].ip,
                                 sizeof(clients[slot].ip), "%s",
                                 inet_ntoa(caddr.sin_addr));
                        clients[slot].authed = (g_secret[0] == '\0');
                        clients[slot].start = now_ts;
                        clients[slot].last = now_ts;
                        log_event("CLIENT_CONNECT",
                                  inet_ntoa(caddr.sin_addr), NULL);
                        send_deadline_reset();
                        {
                            char greet[64];
                            snprintf(greet, sizeof(greet),
                                     "BUSSAFE 1.3 READY%s%s",
                                     g_secret[0] ? " AUTH_REQUIRED" : "",
                                     g_state_degraded ? " DEGRADED" : "");
                            reply1(client_fd, greet);
                        }
                    }
                }
            }
            for (i = 0; i < MAX_CLIENTS; i++) {
                client_t *c = &clients[i];
                int close_it = 0;
                if (c->fd < 0) continue;
                if (now_ts.tv_sec - c->start.tv_sec > 120 ||
                    now_ts.tv_sec - c->last.tv_sec > 30 ||
                    (g_secret[0] && !c->authed &&
                     now_ts.tv_sec - c->start.tv_sec > 10))
                    close_it = 1;   /* life / idle / auth cap */
                if (!close_it && c->fd < FD_SETSIZE && FD_ISSET(c->fd, &rfds)) {
                    char chunk[1024];
                    ssize_t r = recv(c->fd, chunk, sizeof(chunk), 0);
                    ssize_t k;
                    if (r <= 0) {
                        close_it = 1;
                    } else {
                        c->last = now_ts;
                        for (k = 0; k < r && !close_it; k++) {
                            char ch = chunk[k];
                            if (ch == '\n') {
                                c->line[c->pos] = '\0';
                                if (c->pos > 0 &&
                                    c->line[c->pos - 1] == '\r')
                                    c->line[c->pos - 1] = '\0';
                                /* Never execute a truncated/control-
                                 * laden line: padding "ENDROUTE" past
                                 * LINE_LEN used to hide trailing junk
                                 * from strict-arity checks, and an
                                 * embedded NUL hid everything after it
                                 * from the C parser. */
                                if (c->overflow) {
                                    reply1(c->fd, "ERR BADARG line too long");
                                } else if (c->bad) {
                                    reply1(c->fd,
                                           "ERR BADARG control bytes in line");
                                } else if (handle_command(c->fd, c->line,
                                                          &c->authed, c->ip)) {
                                    close_it = 1;   /* QUIT / AUTH failed */
                                }
                                c->pos = 0; c->overflow = 0; c->bad = 0;
                            } else {
                                unsigned char uc = (unsigned char)ch;
                                if ((uc < 0x20 && ch != '\t' && ch != '\r') ||
                                    uc == 0x7f)
                                    c->bad = 1;
                                if (c->pos < LINE_LEN - 1)
                                    c->line[c->pos++] = ch;
                                else
                                    c->overflow = 1;
                            }
                        }
                    }
                }
                if (close_it) {
                    close(c->fd);
                    c->fd = -1;
                    log_event("CLIENT_DISCONNECT", NULL, NULL);
                }
            }
        }
        for (i = 0; i < MAX_CLIENTS; i++)
            if (clients[i].fd >= 0) close(clients[i].fd);
    }

    close(listen_fd);
    log_event("BUSSAFE_MONITOR_STOP", NULL, NULL);
    return 0;
}
