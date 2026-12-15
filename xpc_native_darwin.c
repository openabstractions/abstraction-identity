//go:build darwin && cgo

#include "xpc_native.h"
#include "sealed_resource_native.h"

#include <AvailabilityMacros.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <libproc.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <xpc/xpc.h>

#define OA_PROTOCOL 1
#define OA_MAX_CONNECTIONS 512
#define OA_MAX_SESSIONS 128
#define OA_MAX_ACTIVE_REQUESTS 256

/* A cancellation wakes the one wait sleeping on it: fire signals the
   semaphore that wait registered. */
struct oa_xpc_cancel {
  atomic_uchar fired;
  pthread_mutex_t mutex;
  dispatch_semaphore_t waiter;
  pthread_mutex_t *cond_mutex;
  pthread_cond_t *cond;
};
/* The calls in flight on one client's connections. An invalid or interrupted
   connection ends every one of them at once (unavailable); each connection's
   event handler holds a reference until its final invalid event. */
typedef struct reply_wait reply_wait;
typedef struct {
  pthread_mutex_t mutex;
  reply_wait *pending;
  atomic_uchar broken;
  atomic_uint refs;
} oa_xpc_waits;
struct oa_xpc_process {
  SecCodeRef code;
};

void *oa_xpc_process_sealed_resource_code(oa_xpc_process *p) {
  return p ? p->code : NULL;
}
struct oa_xpc_request {
  xpc_object_t message;
  xpc_connection_t remote;
  void *bytes;
  size_t length;
  oa_xpc_identity identity;
  char path[PROC_PIDPATHINFO_MAXSIZE];
  char generation[96];
  char identifier[256], team[128], cdhash[129], status[256], refusal[96];
  atomic_uchar replied, closed;
  uint8_t one_way;
  dispatch_semaphore_t done;
  struct oa_xpc_request *next;
  struct oa_xpc_request *active_next;
  struct oa_xpc_listener *listener;
  /* Go's reference and, for a request in parts, its session peer's. */
  atomic_uint refs;
  /* A request in parts (ipc IPC-S13). part_mutex guards message and the
     fields below. The message awaiting an answer carries the part on offer;
     its answer "continue" goes when the reader asks for the next part, so
     the sender has one part in flight. */
  uint8_t continued;
  pthread_mutex_t part_mutex;
  pthread_cond_t part_ready;
  const uint8_t *part;
  size_t part_length, part_read;
  uint8_t part_offered, part_final, awaiting, request_done;
  /* An answer given while no message awaited one: the request's next
     message receives it. */
  xpc_object_t deferred;
};
typedef struct oa_xpc_tracked_connection {
  xpc_connection_t connection;
  struct oa_xpc_tracked_connection *next;
} oa_xpc_tracked_connection;
typedef struct oa_xpc_session_state oa_xpc_session_state;
struct oa_xpc_listener {
  xpc_connection_t bootstrap;
  dispatch_queue_t queue;
  pthread_mutex_t mutex;
  pthread_cond_t condition;
  struct oa_xpc_request *head, *tail;
  struct oa_xpc_request *active_requests;
  oa_xpc_tracked_connection *connections;
  oa_xpc_session_state *sessions;
  size_t connection_count, session_count, active_request_count;
  size_t max_frame;
  atomic_uchar closed;
  atomic_uint refs;
  /* An anonymous listener serves one runtime: the process it handed its
     endpoint to (A4). It takes no handoffs itself. */
  uint8_t anonymous;
  atomic_int bound_pid;
  uint32_t bound_euid;
  /* The capability word of the session hello (ipc IPC-S6), answered in the
     bootstrap reply; zero answers none. parts says the listener takes
     requests in parts (IPC-S13). */
  _Atomic uint64_t capabilities;
  atomic_uchar parts;
};
struct oa_xpc_client {
  xpc_connection_t bootstrap, session;
  dispatch_queue_t queue;
  char *generation, *expected_path, *requirement;
  uint32_t expected_euid;
  /* The bootstrap reply's coherent connection pid (ID-M3), recorded when
     validate_expected accepted it, for ConfirmServerInstance (ID-M8). */
  int32_t server_pid;
  /* Set once ConfirmServerInstance has proven server_pid's instance: every
     later reply must come from that pid (ID-M8). Zero until then. */
  atomic_int pinned_pid;
  size_t max_reply;
  /* The bootstrap reply's capabilities, zero when it names none. */
  uint64_t capabilities;
  atomic_uchar closed;
  oa_xpc_waits *waits;
  uint8_t bootstrap_watched, session_watched;
};

uint64_t oa_xpc_now_ns(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC_RAW, &t);
  return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}
uint8_t oa_xpc_available(void) {
  if (__builtin_available(macOS 12.0, *))
    return 1;
  return 0;
}
const char *oa_xpc_error_text(oa_xpc_status s) {
  switch (s) {
  case OA_XPC_OK:
    return "ok";
  case OA_XPC_CLOSED:
    return "closed";
  case OA_XPC_TIMEOUT:
    return "timeout";
  case OA_XPC_CANCELLED:
    return "cancelled";
  case OA_XPC_INVALID_ARGUMENT:
    return "invalid argument";
  case OA_XPC_UNTRUSTED:
    return "untrusted";
  case OA_XPC_PROTOCOL:
    return "protocol error";
  case OA_XPC_UNAVAILABLE:
    return "unavailable";
  case OA_XPC_CALLER_PROOF_UNMET:
    return "caller proof unmet";
  case OA_XPC_OCCURRENCE_ENDED:
    return "captured process occurrence ended";
  case OA_XPC_TOO_LARGE:
    return "request too large";
  default:
    return "system error";
  }
}
oa_xpc_status oa_xpc_cancel_create(oa_xpc_cancel **out) {
  if (!out)
    return OA_XPC_INVALID_ARGUMENT;
  *out = calloc(1, sizeof(**out));
  if (!*out)
    return OA_XPC_SYSTEM;
  pthread_mutex_init(&(*out)->mutex, NULL);
  return OA_XPC_OK;
}
void oa_xpc_cancel_fire(oa_xpc_cancel *c) {
  if (!c)
    return;
  pthread_mutex_lock(&c->mutex);
  atomic_store(&c->fired, 1);
  if (c->waiter)
    dispatch_semaphore_signal(c->waiter);
  if (c->cond) {
    pthread_mutex_lock(c->cond_mutex);
    pthread_cond_broadcast(c->cond);
    pthread_mutex_unlock(c->cond_mutex);
  }
  pthread_mutex_unlock(&c->mutex);
}
/* Registers the condition a wait sleeps on; the waiter calls this without
   holding m, and fire takes m after the token's own mutex. */
static void cancel_watch_cond(oa_xpc_cancel *c, pthread_mutex_t *m,
                              pthread_cond_t *cv) {
  if (!c)
    return;
  pthread_mutex_lock(&c->mutex);
  c->cond_mutex = m;
  c->cond = cv;
  pthread_mutex_unlock(&c->mutex);
}
/* Sleeps on cv until it is signalled or the caller's deadline passes. */
static int cond_deadline_wait(pthread_cond_t *cv, pthread_mutex_t *m,
                              uint64_t deadline) {
  if (!deadline)
    return pthread_cond_wait(cv, m);
  uint64_t now = oa_xpc_now_ns();
  if (now >= deadline)
    return ETIMEDOUT;
  uint64_t span = deadline - now;
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  ts.tv_sec += (time_t)(span / 1000000000ull);
  ts.tv_nsec += (long)(span % 1000000000ull);
  if (ts.tv_nsec >= 1000000000) {
    ts.tv_sec++;
    ts.tv_nsec -= 1000000000;
  }
  return pthread_cond_timedwait(cv, m, &ts);
}
void oa_xpc_cancel_free(oa_xpc_cancel *c) {
  if (!c)
    return;
  pthread_mutex_destroy(&c->mutex);
  free(c);
}
static int cancelled(oa_xpc_cancel *c) { return c && atomic_load(&c->fired); }
static int valid_service_name(const char *service) {
  if (!service)
    return 0;
  size_t length = strlen(service);
  return length > 0 && length <= 255 && !strpbrk(service, "/\\\r\n");
}

static void copy_cf(CFTypeRef value, char *out, size_t size) {
  out[0] = 0;
  if (value && CFGetTypeID(value) == CFStringGetTypeID())
    CFStringGetCString((CFStringRef)value, out, size, kCFStringEncodingUTF8);
}
static void copy_hex(CFTypeRef value, char *out, size_t size) {
  out[0] = 0;
  if (!value || CFGetTypeID(value) != CFDataGetTypeID())
    return;
  CFDataRef d = (CFDataRef)value;
  const UInt8 *b = CFDataGetBytePtr(d);
  size_t n = (size_t)CFDataGetLength(d), at = 0;
  for (size_t i = 0; i < n && at + 2 < size; ++i)
    at += (size_t)snprintf(out + at, size - at, "%02x", b[i]);
}
static void copy_url(CFTypeRef value, char *out, size_t size) {
  out[0] = 0;
  if (value && CFGetTypeID(value) == CFURLGetTypeID())
    CFURLGetFileSystemRepresentation((CFURLRef)value, 1, (UInt8 *)out, size);
}
/* Code signing bits (kern/cs_blobs.h), read from kSecCodeInfoStatus. */
#define OA_CS_VALID 0x00000001u
#define OA_CS_GET_TASK_ALLOW 0x00000004u
#define OA_CS_FORCED_LV 0x00000010u
#define OA_CS_REQUIRE_LV 0x00002000u
#define OA_CS_RUNTIME 0x00010000u
#define OA_CS_DEBUGGED 0x10000000u
static int entitled(CFDictionaryRef info, const char *name) {
  CFTypeRef all = CFDictionaryGetValue(info, kSecCodeInfoEntitlementsDict);
  if (!all || CFGetTypeID(all) != CFDictionaryGetTypeID())
    return 0;
  CFStringRef key = CFStringCreateWithCString(NULL, name, kCFStringEncodingUTF8);
  if (!key)
    return 1;
  CFTypeRef value = CFDictionaryGetValue((CFDictionaryRef)all, key);
  CFRelease(key);
  return value == kCFBooleanTrue;
}
/* The cdhash of the static code at path, independent of the message. */
static int static_cdhash(const char *path, char *out, size_t size) {
  out[0] = 0;
  CFURLRef url = CFURLCreateFromFileSystemRepresentation(
      NULL, (const UInt8 *)path, (CFIndex)strlen(path), 0);
  SecStaticCodeRef code = NULL;
  CFDictionaryRef info = NULL;
  if (url && SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code) ==
                 errSecSuccess &&
      SecCodeCopySigningInformation(code, kSecCSDefaultFlags, &info) ==
          errSecSuccess &&
      info)
    copy_hex(CFDictionaryGetValue(info, kSecCodeInfoUnique), out, size);
  if (info)
    CFRelease(info);
  if (code)
    CFRelease(code);
  if (url)
    CFRelease(url);
  return out[0] != 0;
}
static int requirement_holds(SecCodeRef code, const char *cdhash) {
  char text[160];
  snprintf(text, sizeof(text), "cdhash H\"%s\"", cdhash);
  CFStringRef string =
      CFStringCreateWithCString(NULL, text, kCFStringEncodingUTF8);
  if (!string)
    return 0;
  SecRequirementRef requirement = NULL;
  OSStatus st =
      SecRequirementCreateWithString(string, kSecCSDefaultFlags, &requirement);
  CFRelease(string);
  if (st != errSecSuccess || !requirement)
    return 0;
  st = SecCodeCheckValidity(code, kSecCSDefaultFlags, requirement);
  CFRelease(requirement);
  return st == errSecSuccess;
}
/* Ruling 2026-12-06 section 3 (ID-M6), conditions 2 to 5. Returns NULL when
   the code proves a program, else the condition that failed. */
static const char *program_refusal(SecCodeRef code, CFDictionaryRef info,
                                   const char *path) {
  char hash[129];
  if (!path[0] || !static_cdhash(path, hash, sizeof(hash)))
    return "the program file's static code could not be read";
  if (!requirement_holds(code, hash))
    return "the running code fails the requirement of the file at its path";
  uint32_t flags = 0;
  CFTypeRef value = CFDictionaryGetValue(info, kSecCodeInfoStatus);
  if (value && CFGetTypeID(value) == CFNumberGetTypeID())
    CFNumberGetValue((CFNumberRef)value, kCFNumberSInt32Type, &flags);
  if (!(flags & OA_CS_VALID) || !(flags & OA_CS_RUNTIME))
    return "the code runs without hardened runtime";
  if (!(flags & (OA_CS_REQUIRE_LV | OA_CS_FORCED_LV)) &&
      entitled(info, "com.apple.security.cs.disable-library-validation"))
    return "the code runs without library validation";
  if (flags & (OA_CS_GET_TASK_ALLOW | OA_CS_DEBUGGED))
    return "the code allows or has a debugger";
  if (entitled(info, "com.apple.security.cs.allow-dyld-environment-variables"))
    return "the code allows dyld environment variables";
  return NULL;
}
/* The running process's own cdhash, when its own code proves a program
   under ID-M6. Otherwise why names the failed step. */
int oa_xpc_self_cdhash(char *out, size_t size, char *why, size_t whysize) {
  out[0] = 0;
  why[0] = 0;
  SecCodeRef code = NULL;
  if (SecCodeCopySelf(kSecCSDefaultFlags, &code) != errSecSuccess || !code) {
    snprintf(why, whysize, "the running code could not be read");
    return 0;
  }
  if (SecCodeCheckValidity(code, kSecCSDefaultFlags, NULL) != errSecSuccess) {
    CFRelease(code);
    snprintf(why, whysize, "the running code is not valid");
    return 0;
  }
  CFDictionaryRef info = NULL;
  if (SecCodeCopySigningInformation(code,
                                    kSecCSSigningInformation |
                                        kSecCSDynamicInformation,
                                    &info) != errSecSuccess ||
      !info) {
    CFRelease(code);
    snprintf(why, whysize, "the running code's signature could not be read");
    return 0;
  }
  char path[PATH_MAX];
  copy_url(CFDictionaryGetValue(info, kSecCodeInfoMainExecutable), path,
           sizeof(path));
  const char *refusal = program_refusal(code, info, path);
  if (refusal) {
    snprintf(why, whysize, "%s", refusal);
  } else {
    copy_hex(CFDictionaryGetValue(info, kSecCodeInfoUnique), out, size);
    if (!out[0])
      snprintf(why, whysize, "the running code carries no cdhash");
  }
  CFRelease(info);
  CFRelease(code);
  return out[0] != 0;
}

static oa_xpc_status identify(xpc_object_t message,
                              xpc_connection_t handler_peer,
                              oa_xpc_request *r) {
  xpc_connection_t remote = xpc_dictionary_get_remote_connection(message);
  if (!remote || (handler_peer && remote != handler_peer)) {
    return OA_XPC_UNTRUSTED;
  }
  SecCodeRef code = NULL;
  OSStatus st = SecCodeCreateWithXPCMessage(message, kSecCSDefaultFlags, &code);
  if (st != errSecSuccess || !code) {
    return OA_XPC_UNTRUSTED;
  }
  /* ID-M2: nothing is read from the signing information until the code is
     valid. */
  st = SecCodeCheckValidity(code, kSecCSDefaultFlags, NULL);
  if (st != errSecSuccess) {
    CFRelease(code);
    return OA_XPC_UNTRUSTED;
  }
  CFDictionaryRef info = NULL;
  st = SecCodeCopySigningInformation(code,
                                     kSecCSSigningInformation |
                                         kSecCSRequirementInformation |
                                         kSecCSDynamicInformation,
                                     &info);
  if (st != errSecSuccess || !info) {
    CFRelease(code);
    return OA_XPC_UNTRUSTED;
  }
  copy_url(CFDictionaryGetValue(info, kSecCodeInfoMainExecutable), r->path,
           sizeof(r->path));
  const char *refusal = program_refusal(code, info, r->path);
  snprintf(r->refusal, sizeof(r->refusal), "%s", refusal ? refusal : "");
  r->identity.program_code = refusal == NULL;
  r->identity.program_refusal = r->refusal;
  copy_cf(CFDictionaryGetValue(info, kSecCodeInfoIdentifier), r->identifier,
          sizeof(r->identifier));
  copy_cf(CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier), r->team,
          sizeof(r->team));
  copy_hex(CFDictionaryGetValue(info, kSecCodeInfoUnique), r->cdhash,
           sizeof(r->cdhash));
  CFRelease(info);
  CFRelease(code);
  r->remote = xpc_retain(remote);
  r->message = xpc_retain(message);
  r->identity.connection_pid = xpc_connection_get_pid(remote);
  /* Public XPC exposes PID/EUID on the exact dictionary's remote connection.
     It does not expose audit-token pidversion/session fields for this API. */
  r->identity.message_pid = 0;
  r->identity.connection_euid = xpc_connection_get_euid(remote);
  r->identity.connection_egid = xpc_connection_get_egid(remote);
  r->identity.message_path = r->path;
  r->identity.signing_identifier = r->identifier;
  r->identity.team_identifier = r->team;
  r->identity.cdhash = r->cdhash;
  strcpy(r->status, "valid");
  r->identity.signing_status = r->status;
  r->identity.message_code_valid = 1;
  char pidpath[PROC_PIDPATHINFO_MAXSIZE] = {0};
  if (proc_pidpath(r->identity.connection_pid, pidpath, sizeof(pidpath)) > 0 &&
      r->path[0])
    r->identity.connection_path_matches_message = strcmp(pidpath, r->path) == 0;
  /* The remote connection is obtained from this exact dictionary. Transfer
     probes show its PID/EUID move with the message sender; code and proc path
     must still agree before this conjunction is authority-bearing. */
  r->identity.connection_principal_message_coherent =
      r->identity.message_code_valid &&
      r->identity.connection_path_matches_message;
  return r->identity.connection_path_matches_message ? OA_XPC_OK
                                                     : OA_XPC_UNTRUSTED;
}
/* why, when not NULL, receives the condition that failed. */
static oa_xpc_status validate_expected(xpc_object_t message, const char *path,
                                       uint32_t euid, int32_t *pid,
                                       char *why, size_t why_len) {
  oa_xpc_request proof = {0};
  oa_xpc_status status = identify(message, NULL, &proof);
  const char *failed = NULL;
  int other_file = 0;
  if (status != OA_XPC_OK)
    failed = "the server's code could not be read";
  else if (!proof.identity.program_code)
    failed = proof.refusal;
  else if (proof.identity.connection_euid != euid)
    failed = "the server runs under another account";
  else if ((other_file = strcmp(proof.path, path) != 0))
    failed = "the server's program is another file";
  if (failed && status == OA_XPC_OK)
    status = OA_XPC_UNTRUSTED;
  if (failed && why && why_len) {
    if (other_file)
      snprintf(why, why_len, "%s: expected %s, proved %s", failed, path, proof.path);
    else
      snprintf(why, why_len, "%s", failed);
  }
  if (status == OA_XPC_OK && pid)
    *pid = proof.identity.connection_pid;
  if (proof.message)
    xpc_release(proof.message);
  if (proof.remote)
    xpc_release(proof.remote);
  return status;
}
/* Sleeps on sem until it is signalled, the cancellation fires or the
   caller's deadline passes; nothing wakes it in between. */
static int deadline_wait(dispatch_semaphore_t sem, uint64_t deadline,
                         oa_xpc_cancel *cancel) {
  if (cancel) {
    pthread_mutex_lock(&cancel->mutex);
    cancel->waiter = sem;
    pthread_mutex_unlock(&cancel->mutex);
  }
  int status = OA_XPC_OK;
  if (cancelled(cancel)) {
    status = OA_XPC_CANCELLED;
  } else {
    uint64_t now = oa_xpc_now_ns();
    if (deadline && now >= deadline)
      status = OA_XPC_TIMEOUT;
    else if (dispatch_semaphore_wait(
                 sem, deadline ? dispatch_time(DISPATCH_TIME_NOW,
                                               (int64_t)(deadline - now))
                               : DISPATCH_TIME_FOREVER) != 0)
      status = OA_XPC_TIMEOUT;
    else if (cancelled(cancel))
      status = OA_XPC_CANCELLED;
  }
  if (cancel) {
    pthread_mutex_lock(&cancel->mutex);
    cancel->waiter = NULL;
    pthread_mutex_unlock(&cancel->mutex);
  }
  return status;
}
static void listener_retain(oa_xpc_listener *l);
static void listener_release(oa_xpc_listener *l);
static int enqueue(oa_xpc_listener *l, oa_xpc_request *r) {
  pthread_mutex_lock(&l->mutex);
  if (atomic_load(&l->closed) ||
      l->active_request_count >= OA_MAX_ACTIVE_REQUESTS) {
    pthread_mutex_unlock(&l->mutex);
    return 0;
  }
  r->listener = l;
  listener_retain(l);
  r->active_next = l->active_requests;
  l->active_requests = r;
  l->active_request_count++;
  if (l->tail)
    l->tail->next = r;
  else
    l->head = r;
  l->tail = r;
  pthread_cond_signal(&l->condition);
  pthread_mutex_unlock(&l->mutex);
  return 1;
}
static void cancel_peer_requests(oa_xpc_listener *l, xpc_connection_t peer) {
  pthread_mutex_lock(&l->mutex);
  for (oa_xpc_request *r = l->active_requests; r; r = r->active_next)
    if (!peer || r->remote == peer)
      oa_xpc_request_cancel(r);
  pthread_mutex_unlock(&l->mutex);
}
static int track_connection(oa_xpc_listener *l, xpc_connection_t connection) {
  oa_xpc_tracked_connection *entry = calloc(1, sizeof(*entry));
  if (!entry)
    return 0;
  entry->connection = xpc_retain(connection);
  pthread_mutex_lock(&l->mutex);
  if (atomic_load(&l->closed) || l->connection_count >= OA_MAX_CONNECTIONS) {
    pthread_mutex_unlock(&l->mutex);
    xpc_release(entry->connection);
    free(entry);
    return 0;
  }
  entry->next = l->connections;
  l->connections = entry;
  l->connection_count++;
  pthread_mutex_unlock(&l->mutex);
  return 1;
}
static void untrack_connection(oa_xpc_listener *l,
                               xpc_connection_t connection) {
  pthread_mutex_lock(&l->mutex);
  oa_xpc_tracked_connection **at = &l->connections;
  while (*at && (*at)->connection != connection)
    at = &(*at)->next;
  oa_xpc_tracked_connection *entry = *at;
  if (entry)
    *at = entry->next;
  if (entry)
    l->connection_count--;
  pthread_mutex_unlock(&l->mutex);
  if (entry) {
    xpc_release(entry->connection);
    free(entry);
  }
}
static void send_refusal(xpc_object_t event, xpc_connection_t peer,
                         const char *generation) {
  if (xpc_get_type(event) != XPC_TYPE_DICTIONARY)
    return;
  xpc_object_t reply = xpc_dictionary_create_reply(event);
  if (!reply)
    return;
  xpc_dictionary_set_string(reply, "status", "refused");
  if (generation)
    xpc_dictionary_set_string(reply, "generation", generation);
  xpc_connection_send_message(peer, reply);
  xpc_release(reply);
}
static void send_busy(xpc_object_t event, xpc_connection_t peer,
                      const char *generation) {
  if (xpc_get_type(event) != XPC_TYPE_DICTIONARY)
    return;
  xpc_object_t reply = xpc_dictionary_create_reply(event);
  if (!reply)
    return;
  xpc_dictionary_set_string(reply, "status", "busy");
  if (generation)
    xpc_dictionary_set_string(reply, "generation", generation);
  xpc_connection_send_message(peer, reply);
  xpc_release(reply);
}
struct oa_xpc_session_state {
  oa_xpc_listener *listener;
  xpc_connection_t anonymous_listener;
  int32_t bootstrap_pid;
  uint32_t bootstrap_euid;
  char generation[96];
  char cdhash[129];
  atomic_uchar closed;
  atomic_uchar bootstrap_active, anonymous_active, retirement_scheduled;
  atomic_uint peer_count;
  oa_xpc_session_state *next;
};

static void listener_retain(oa_xpc_listener *l) { atomic_fetch_add(&l->refs, 1); }
static void listener_destroy(oa_xpc_listener *l) {
  if (l->bootstrap)
    xpc_release(l->bootstrap);
  oa_xpc_tracked_connection *connection = l->connections;
  while (connection) {
    oa_xpc_tracked_connection *next = connection->next;
    xpc_release(connection->connection);
    free(connection);
    connection = next;
  }
  oa_xpc_session_state *session = l->sessions;
  while (session) {
    oa_xpc_session_state *next = session->next;
    if (session->anonymous_listener)
      xpc_release(session->anonymous_listener);
    free(session);
    session = next;
  }
#if !OS_OBJECT_USE_OBJC
  dispatch_release(l->queue);
#endif
  pthread_cond_destroy(&l->condition);
  pthread_mutex_destroy(&l->mutex);
  free(l);
}
static void listener_release(oa_xpc_listener *l) {
  if (atomic_fetch_sub(&l->refs, 1) == 1)
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
      listener_destroy(l);
    });
}

static void maybe_retire_session(oa_xpc_session_state *state) {
  if (!state || atomic_load(&state->bootstrap_active) ||
      atomic_load(&state->anonymous_active) || atomic_load(&state->peer_count) ||
      atomic_load(&state->listener->closed) ||
      atomic_exchange(&state->retirement_scheduled, 1))
    return;
  listener_retain(state->listener);
  dispatch_async(state->listener->queue, ^{
    oa_xpc_listener *l = state->listener;
    if (atomic_load(&l->closed)) {
      listener_release(l);
      return;
    }
    pthread_mutex_lock(&l->mutex);
    oa_xpc_session_state **at = &l->sessions;
    while (*at && *at != state)
      at = &(*at)->next;
    int found = *at == state;
    if (found)
      *at = state->next;
    if (found)
      l->session_count--;
    pthread_mutex_unlock(&l->mutex);
    free(state);
    listener_release(l);
  });
}

static void cancel_with_noop_handler(xpc_connection_t connection) {
  // An owned connection may be inactive and lack a handler after setup fails.
  // Cancel before activation so cleanup cannot send a bootstrap or session call.
  xpc_connection_set_event_handler(connection, ^(xpc_object_t event) {
    (void)event;
  });
  xpc_connection_cancel(connection);
  xpc_connection_activate(connection);
}
static void close_session(oa_xpc_session_state *state) {
  if (!state || atomic_exchange(&state->closed, 1))
    return;
  if (state->anonymous_listener)
    xpc_connection_cancel(state->anonymous_listener);
}

static void close_untracked_session(oa_xpc_session_state *state) {
  close_session(state);
  if (state->anonymous_listener) {
    cancel_with_noop_handler(state->anonymous_listener);
    xpc_release(state->anonymous_listener);
    state->anonymous_listener = NULL;
  }
}

static void request_unref(oa_xpc_request *r);
/* A request token: 16 lowercase hexadecimal characters, fresh per call. */
static int valid_request_token(const char *token) {
  if (!token || strlen(token) != 16)
    return 0;
  for (size_t i = 0; i < 16; ++i)
    if (!((token[i] >= 'a' && token[i] <= 'f') ||
          (token[i] >= '0' && token[i] <= '9')))
      return 0;
  return 1;
}
static int offer_part(oa_xpc_request *r, xpc_object_t event,
                      const void *bytes, size_t length, int final);
static void session_peer(oa_xpc_session_state *state, xpc_connection_t peer) {
  __block uint8_t finished = 0;
  /* The request whose parts are arriving on this connection, with the
     peer's reference, and the token its sender put on each of its
     messages. */
  __block oa_xpc_request *open_parts = NULL;
  /* In a struct: a block cannot refer to an array. */
  __block struct {
    char text[17];
  } open_token = {{0}};
  int same = xpc_connection_get_pid(peer) == state->bootstrap_pid &&
             xpc_connection_get_euid(peer) == state->bootstrap_euid;
  if (!track_connection(state->listener, peer)) {
    xpc_connection_cancel(peer);
    return;
  }
  atomic_fetch_add(&state->peer_count, 1);
  listener_retain(state->listener);
  xpc_connection_set_event_handler(peer, ^(xpc_object_t event) {
    if (xpc_get_type(event) != XPC_TYPE_DICTIONARY) {
      if (finished)
        return;
      finished = 1;
      cancel_peer_requests(state->listener, peer);
      if (open_parts) {
        oa_xpc_request_cancel(open_parts);
        request_unref(open_parts);
        open_parts = NULL;
      }
      xpc_connection_set_event_handler(peer, ^(xpc_object_t ignored) {
        (void)ignored;
      });
      untrack_connection(state->listener, peer);
      atomic_fetch_sub(&state->peer_count, 1);
      maybe_retire_session(state);
      listener_release(state->listener);
      return;
    }
    if (!same || atomic_load(&state->closed)) {
      send_refusal(event, peer, state->generation);
      return;
    }
    const char *got = xpc_dictionary_get_string(event, "generation");
    size_t length = 0;
    const void *bytes = xpc_dictionary_get_data(event, "frame", &length);
    int part = xpc_dictionary_get_bool(event, "part");
    if (!got || strcmp(got, state->generation) || !bytes ||
        length > state->listener->max_frame ||
        (part && !atomic_load(&state->listener->parts))) {
      send_refusal(event, peer, state->generation);
      if (open_parts) {
        oa_xpc_request_cancel(open_parts);
        request_unref(open_parts);
        open_parts = NULL;
      }
      return;
    }
    const char *token = xpc_dictionary_get_string(event, "request");
    if (open_parts && (!token || strcmp(token, open_token.text))) {
      /* A message of another call while a request in parts is open: it
         neither ends nor joins that request. */
      send_refusal(event, peer, state->generation);
      return;
    }
    if (!open_parts && part && !valid_request_token(token)) {
      send_refusal(event, peer, state->generation);
      return;
    }
    if (open_parts) {
      /* The next part, or the ending message, of the request in parts. */
      oa_xpc_request *r = open_parts;
      if (!offer_part(r, event, bytes, length, !part) || !part) {
        request_unref(r);
        open_parts = NULL;
      }
      return;
    }
    oa_xpc_request *r = calloc(1, sizeof(*r));
    if (!r) {
      send_refusal(event, peer, state->generation);
      return;
    }
    r->done = dispatch_semaphore_create(0);
    atomic_init(&r->refs, 1);
    if (identify(event, peer, r) != OA_XPC_OK ||
        strcmp(r->cdhash, state->cdhash)) {
      oa_xpc_request_free(r);
      send_refusal(event, peer, state->generation);
      return;
    }
    if (part) {
      /* The first part: the request reaches the handler now, and its bytes
         stay in the message until the handler reads them. */
      r->continued = 1;
      pthread_mutex_init(&r->part_mutex, NULL);
      pthread_cond_init(&r->part_ready, NULL);
      r->part = bytes;
      r->part_length = length;
      r->part_offered = r->awaiting = 1;
    } else {
      r->bytes = malloc(length ? length : 1);
      if (!r->bytes) {
        oa_xpc_request_free(r);
        return;
      }
      memcpy(r->bytes, bytes, length);
      r->length = length;
      r->one_way = xpc_dictionary_get_bool(event, "one_way");
    }
    snprintf(r->generation, sizeof(r->generation), "%s", state->generation);
    if (!enqueue(state->listener, r)) {
      atomic_store(&r->replied, 1);
      send_busy(event, peer, state->generation);
      oa_xpc_request_free(r);
      return;
    }
    if (part) {
      atomic_fetch_add(&r->refs, 1);
      open_parts = r;
      snprintf(open_token.text, sizeof(open_token.text), "%s", token);
    }
  });
  xpc_connection_activate(peer);
}
/* Handoffs this runtime expects (ruling 2026-12-06 section 2, ID-M7). Each id
   is drawn for one launch and names the program the runtime starts. An entry
   keeps an endpoint only from the child registered under its id; a handoff
   that arrives before the registration waits, unanswered, until it. Only a
   child of this runtime waits, in one slot per process, and a later handoff
   from the same process replaces its earlier one. */
#define OA_MAX_HANDOFFS 1024
#define OA_MAX_PENDING_HANDOFFS 4
typedef struct oa_xpc_handoff_sender {
  xpc_object_t event;
  xpc_connection_t peer;
  int32_t pid;
} oa_xpc_handoff_sender;
typedef struct oa_xpc_handoff {
  char id[33];
  char program[PATH_MAX];
  int32_t pid;
  xpc_endpoint_t endpoint;
  oa_xpc_handoff_sender pending[OA_MAX_PENDING_HANDOFFS];
  size_t pending_count;
  struct oa_xpc_handoff *next;
} oa_xpc_handoff;
static pthread_mutex_t handoff_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t handoff_condition = PTHREAD_COND_INITIALIZER;
static oa_xpc_handoff *handoffs;
static size_t handoff_count;
static int valid_handoff_id(const char *id) {
  if (!id || strlen(id) != 32)
    return 0;
  for (size_t i = 0; i < 32; ++i)
    if (!((id[i] >= 'a' && id[i] <= 'f') || (id[i] >= '0' && id[i] <= '9')))
      return 0;
  return 1;
}
/* Caller holds handoff_mutex. */
static oa_xpc_handoff **find_handoff(const char *id) {
  oa_xpc_handoff **at = &handoffs;
  while (*at && strcmp((*at)->id, id))
    at = &(*at)->next;
  return at;
}
static void answer_handoff(xpc_object_t event, xpc_connection_t peer, int ok) {
  if (!ok) {
    send_refusal(event, peer, NULL);
    return;
  }
  xpc_object_t reply = xpc_dictionary_create_reply(event);
  if (!reply)
    return;
  xpc_dictionary_set_string(reply, "status", "ok");
  xpc_connection_send_message(peer, reply);
  xpc_release(reply);
}
/* Caller holds handoff_mutex. Takes the sender's references. */
static void settle_handoff(oa_xpc_handoff *h, oa_xpc_handoff_sender sender) {
  int ok = sender.pid == h->pid;
  if (ok) {
    xpc_object_t endpoint = xpc_dictionary_get_value(sender.event, "endpoint");
    if (h->endpoint)
      xpc_release(h->endpoint);
    h->endpoint = xpc_retain(endpoint);
    pthread_cond_broadcast(&handoff_condition);
  }
  answer_handoff(sender.event, sender.peer, ok);
  xpc_release(sender.event);
  xpc_release(sender.peer);
}
oa_xpc_status oa_xpc_handoff_expect(const char *id, const char *program) {
  char resolved[PATH_MAX];
  if (!valid_handoff_id(id) || !program || !realpath(program, resolved))
    return OA_XPC_INVALID_ARGUMENT;
  pthread_mutex_lock(&handoff_mutex);
  oa_xpc_status status = OA_XPC_OK;
  if (*find_handoff(id)) {
    status = OA_XPC_INVALID_ARGUMENT;
  } else {
    oa_xpc_handoff *h =
        handoff_count < OA_MAX_HANDOFFS ? calloc(1, sizeof(*h)) : NULL;
    if (h) {
      snprintf(h->id, sizeof(h->id), "%s", id);
      snprintf(h->program, sizeof(h->program), "%s", resolved);
      h->pid = -1;
      h->next = handoffs;
      handoffs = h;
      handoff_count++;
    } else {
      status = OA_XPC_SYSTEM;
    }
  }
  pthread_mutex_unlock(&handoff_mutex);
  return status;
}
oa_xpc_status oa_xpc_handoff_started(const char *id, int32_t pid) {
  if (!valid_handoff_id(id) || pid <= 1)
    return OA_XPC_INVALID_ARGUMENT;
  pthread_mutex_lock(&handoff_mutex);
  oa_xpc_handoff *h = *find_handoff(id);
  oa_xpc_status status = h && h->pid == -1 ? OA_XPC_OK : OA_XPC_INVALID_ARGUMENT;
  if (status == OA_XPC_OK) {
    h->pid = pid;
    for (size_t i = 0; i < h->pending_count; ++i)
      settle_handoff(h, h->pending[i]);
    h->pending_count = 0;
  }
  pthread_mutex_unlock(&handoff_mutex);
  return status;
}
void oa_xpc_handoff_forget(const char *id) {
  if (!valid_handoff_id(id))
    return;
  pthread_mutex_lock(&handoff_mutex);
  oa_xpc_handoff **at = find_handoff(id), *h = *at;
  if (h) {
    *at = h->next;
    handoff_count--;
    h->pid = -1;
    for (size_t i = 0; i < h->pending_count; ++i)
      settle_handoff(h, h->pending[i]);
    if (h->endpoint)
      xpc_release(h->endpoint);
    free(h);
    pthread_cond_broadcast(&handoff_condition);
  }
  pthread_mutex_unlock(&handoff_mutex);
}
/* A pending handoff comes from a process this runtime started. */
static int own_child(int32_t pid) {
  struct proc_bsdinfo info;
  return pid > 1 &&
         proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) ==
             (int)sizeof(info) &&
         (pid_t)info.pbi_ppid == getpid();
}
static void receive_handoff(oa_xpc_listener *l, xpc_object_t event,
                            xpc_connection_t peer) {
  const char *id = xpc_dictionary_get_string(event, "id");
  xpc_object_t endpoint = xpc_dictionary_get_value(event, "endpoint");
  if (l->anonymous || !valid_handoff_id(id) || !endpoint ||
      xpc_get_type(endpoint) != XPC_TYPE_ENDPOINT ||
      xpc_dictionary_get_uint64(event, "protocol") != OA_PROTOCOL) {
    send_refusal(event, peer, NULL);
    return;
  }
  oa_xpc_request proof = {0};
  oa_xpc_status status = identify(event, peer, &proof);
  if (proof.message)
    xpc_release(proof.message);
  if (proof.remote)
    xpc_release(proof.remote);
  pthread_mutex_lock(&handoff_mutex);
  oa_xpc_handoff *h = status == OA_XPC_OK ? *find_handoff(id) : NULL;
  int acceptable = h && proof.identity.program_code &&
                   proof.identity.connection_euid == geteuid() &&
                   strcmp(proof.path, h->program) == 0;
  oa_xpc_handoff_sender sender = {xpc_retain(event), xpc_retain(peer),
                                  proof.identity.connection_pid};
  size_t slot = 0;
  if (acceptable && h->pid == -1)
    while (slot < h->pending_count && h->pending[slot].pid != sender.pid)
      slot++;
  if (acceptable && h->pid == -1 && own_child(sender.pid) &&
      slot < OA_MAX_PENDING_HANDOFFS) {
    if (slot < h->pending_count) {
      oa_xpc_handoff_sender replaced = h->pending[slot];
      send_refusal(replaced.event, replaced.peer, NULL);
      xpc_release(replaced.event);
      xpc_release(replaced.peer);
    } else {
      h->pending_count++;
    }
    h->pending[slot] = sender;
  } else if (acceptable && h->pid != -1) {
    settle_handoff(h, sender);
  } else {
    send_refusal(event, peer, NULL);
    xpc_release(sender.event);
    xpc_release(sender.peer);
  }
  pthread_mutex_unlock(&handoff_mutex);
}
static oa_xpc_status listener_start(const char *service, size_t max,
                                    oa_xpc_listener **out);
static void bootstrap_peer(oa_xpc_listener *l, xpc_connection_t peer) {
  __block oa_xpc_session_state *state = NULL;
  __block uint8_t finished = 0;
  if (!track_connection(l, peer)) {
    xpc_connection_cancel(peer);
    return;
  }
  listener_retain(l);
  xpc_connection_set_event_handler(peer, ^(xpc_object_t event) {
    if (xpc_get_type(event) != XPC_TYPE_DICTIONARY) {
      if (finished)
        return;
      finished = 1;
      close_session(state);
      xpc_connection_set_event_handler(peer, ^(xpc_object_t ignored) {
        (void)ignored;
      });
      untrack_connection(l, peer);
      if (state) {
        atomic_store(&state->bootstrap_active, 0);
        maybe_retire_session(state);
      }
      listener_release(l);
      return;
    }
    if (state)
      return;
    const char *kind = xpc_dictionary_get_string(event, "kind"),
               *challenge = xpc_dictionary_get_string(event, "challenge");
    if (kind && strcmp(kind, "handoff") == 0) {
      receive_handoff(l, event, peer);
      return;
    }
    if (!kind || strcmp(kind, "bootstrap") || !challenge ||
        xpc_dictionary_get_uint64(event, "protocol") != OA_PROTOCOL ||
        xpc_dictionary_get_value(event, "frame")) {
      send_refusal(event, peer, NULL);
      return;
    }
    oa_xpc_request proof = {0};
    oa_xpc_status proof_status = identify(event, peer, &proof);
    if (proof.message)
      xpc_release(proof.message);
    if (proof.remote)
      xpc_release(proof.remote);
    if (proof_status == OA_XPC_OK && l->anonymous &&
        (!proof.identity.program_code ||
         proof.identity.connection_pid != atomic_load(&l->bound_pid) ||
         proof.identity.connection_euid != l->bound_euid))
      proof_status = OA_XPC_UNTRUSTED;
    if (proof_status != OA_XPC_OK) {
      send_refusal(event, peer, NULL);
      return;
    }
    pthread_mutex_lock(&l->mutex);
    int session_available = !atomic_load(&l->closed) &&
                            l->session_count < OA_MAX_SESSIONS;
    if (session_available)
      l->session_count++;
    pthread_mutex_unlock(&l->mutex);
    if (!session_available) {
      send_busy(event, peer, NULL);
      return;
    }
    state = calloc(1, sizeof(*state));
    if (!state) {
      pthread_mutex_lock(&l->mutex);
      l->session_count--;
      pthread_mutex_unlock(&l->mutex);
      send_refusal(event, peer, NULL);
      return;
    }
    state->listener = l;
    atomic_store(&state->bootstrap_active, 1);
    state->bootstrap_pid = proof.identity.connection_pid;
    state->bootstrap_euid = proof.identity.connection_euid;
    snprintf(state->generation, sizeof(state->generation), "%d-%08x%08x",
             getpid(), arc4random(), arc4random());
    snprintf(state->cdhash, sizeof(state->cdhash), "%s", proof.cdhash);
    pthread_mutex_lock(&l->mutex);
    state->next = l->sessions;
    l->sessions = state;
    pthread_mutex_unlock(&l->mutex);
    state->anonymous_listener = xpc_connection_create(NULL, l->queue);
    if (!state->anonymous_listener ||
        !track_connection(l, state->anonymous_listener)) {
      send_refusal(event, peer, NULL);
      close_untracked_session(state);
      return;
    }
    xpc_connection_set_event_handler(
        state->anonymous_listener, ^(xpc_object_t e) {
          if (xpc_get_type(e) == XPC_TYPE_CONNECTION &&
              !atomic_load(&state->closed)) {
            session_peer(state, (xpc_connection_t)e);
          } else if (xpc_get_type(e) != XPC_TYPE_CONNECTION) {
            if (!atomic_exchange(&state->anonymous_active, 0))
              return;
            xpc_connection_t anonymous = state->anonymous_listener;
            state->anonymous_listener = NULL;
            if (anonymous) {
              xpc_connection_set_event_handler(
                  anonymous, ^(xpc_object_t ignored) { (void)ignored; });
              untrack_connection(l, anonymous);
            }
            maybe_retire_session(state);
            listener_release(l);
          }
        });
    listener_retain(l);
    atomic_store(&state->anonymous_active, 1);
    xpc_connection_activate(state->anonymous_listener);
    xpc_release(state->anonymous_listener);
    xpc_endpoint_t endpoint = xpc_endpoint_create(state->anonymous_listener);
    xpc_object_t reply = xpc_dictionary_create_reply(event);
    xpc_dictionary_set_string(reply, "status", "ok");
    xpc_dictionary_set_string(reply, "challenge", challenge);
    xpc_dictionary_set_string(reply, "generation", state->generation);
    xpc_dictionary_set_value(reply, "endpoint", endpoint);
    uint64_t capabilities = atomic_load(&l->capabilities);
    if (capabilities)
      xpc_dictionary_set_uint64(reply, "capabilities", capabilities);
    xpc_connection_send_message(peer, reply);
    xpc_release(reply);
    xpc_release(endpoint);
  });
  xpc_connection_activate(peer);
}
oa_xpc_status oa_xpc_listener_open(const char *service, size_t max,
                                   oa_xpc_listener **out) {
  if (!valid_service_name(service) || !max || !out)
    return OA_XPC_INVALID_ARGUMENT;
  return listener_start(service, max, out);
}
oa_xpc_status oa_xpc_listener_open_anonymous(size_t max,
                                             oa_xpc_listener **out) {
  if (!max || !out)
    return OA_XPC_INVALID_ARGUMENT;
  return listener_start(NULL, max, out);
}
/* service NULL opens an anonymous listener whose bootstrap admits nobody
   until oa_xpc_listener_handoff binds it to the runtime. */
static oa_xpc_status listener_start(const char *service, size_t max,
                                    oa_xpc_listener **out) {
  oa_xpc_listener *l = calloc(1, sizeof(*l));
  if (!l)
    return OA_XPC_SYSTEM;
  l->max_frame = max;
  l->anonymous = service == NULL;
  atomic_init(&l->bound_pid, -1);
  atomic_init(&l->refs, 1);
  pthread_mutex_init(&l->mutex, NULL);
  pthread_cond_init(&l->condition, NULL);
  l->queue = dispatch_queue_create("org.openabstractions.xpc.server",
                                   DISPATCH_QUEUE_SERIAL);
  l->bootstrap = service ? xpc_connection_create_mach_service(
                               service, l->queue,
                               XPC_CONNECTION_MACH_SERVICE_LISTENER)
                         : xpc_connection_create(NULL, l->queue);
  if (!l->bootstrap) {
    oa_xpc_listener_free(l);
    return OA_XPC_SYSTEM;
  }
  listener_retain(l);
  __block uint8_t bootstrap_finished = 0;
  xpc_connection_set_event_handler(l->bootstrap, ^(xpc_object_t e) {
    if (xpc_get_type(e) == XPC_TYPE_CONNECTION) {
      bootstrap_peer(l, (xpc_connection_t)e);
    } else {
      if (bootstrap_finished)
        return;
      bootstrap_finished = 1;
      xpc_connection_set_event_handler(l->bootstrap, ^(xpc_object_t ignored) {
        (void)ignored;
      });
      // Mach-service creation is intentionally asynchronous. In particular,
      // XPC_ERROR_CONNECTION_INVALID is the registration result for a name the
      // current launchd job does not own. Make that terminal state observable
      // to Accept before releasing the handler's listener reference.
      oa_xpc_listener_close(l);
      listener_release(l);
    }
  });
  xpc_connection_activate(l->bootstrap);
  *out = l;
  return OA_XPC_OK;
}
oa_xpc_status oa_xpc_listener_next(oa_xpc_listener *l, uint64_t deadline,
                                   oa_xpc_cancel *cancel,
                                   oa_xpc_request **out) {
  if (!l || !out)
    return OA_XPC_INVALID_ARGUMENT;
  *out = NULL;
  cancel_watch_cond(cancel, &l->mutex, &l->condition);
  pthread_mutex_lock(&l->mutex);
  while (!l->head && !atomic_load(&l->closed)) {
    if (cancelled(cancel)) {
      pthread_mutex_unlock(&l->mutex);
      cancel_watch_cond(cancel, NULL, NULL);
      return OA_XPC_CANCELLED;
    }
    uint64_t now = oa_xpc_now_ns();
    if (deadline && now >= deadline) {
      pthread_mutex_unlock(&l->mutex);
      cancel_watch_cond(cancel, NULL, NULL);
      return OA_XPC_TIMEOUT;
    }
    cond_deadline_wait(&l->condition, &l->mutex, deadline);
  }
  if (!l->head) {
    pthread_mutex_unlock(&l->mutex);
    cancel_watch_cond(cancel, NULL, NULL);
    return OA_XPC_CLOSED;
  }
  *out = l->head;
  l->head = l->head->next;
  if (!l->head)
    l->tail = NULL;
  pthread_mutex_unlock(&l->mutex);
  cancel_watch_cond(cancel, NULL, NULL);
  return OA_XPC_OK;
}
void oa_xpc_listener_close(oa_xpc_listener *l) {
  if (!l || atomic_exchange(&l->closed, 1))
    return;
  if (l->bootstrap)
    xpc_connection_cancel(l->bootstrap);
  pthread_mutex_lock(&l->mutex);
  for (oa_xpc_tracked_connection *e = l->connections; e; e = e->next)
    xpc_connection_cancel(e->connection);
  for (oa_xpc_request *r = l->active_requests; r; r = r->active_next)
    oa_xpc_request_cancel(r);
  pthread_cond_broadcast(&l->condition);
  pthread_mutex_unlock(&l->mutex);
}
void oa_xpc_listener_free(oa_xpc_listener *l) {
  if (!l)
    return;
  oa_xpc_listener_close(l);
  pthread_mutex_lock(&l->mutex);
  oa_xpc_request *queued = l->head;
  l->head = NULL;
  l->tail = NULL;
  pthread_mutex_unlock(&l->mutex);
  while (queued) {
    oa_xpc_request *next = queued->next;
    oa_xpc_request_free(queued);
    queued = next;
  }
  listener_release(l);
}
oa_xpc_status oa_xpc_request_bytes(oa_xpc_request *r, const void **b,
                                   size_t *n) {
  if (!r || !b || !n)
    return OA_XPC_INVALID_ARGUMENT;
  *b = r->bytes;
  *n = r->length;
  return OA_XPC_OK;
}
oa_xpc_status oa_xpc_request_identity(oa_xpc_request *r, oa_xpc_identity *i) {
  if (!r || !i)
    return OA_XPC_INVALID_ARGUMENT;
  *i = r->identity;
  return OA_XPC_OK;
}
oa_xpc_status oa_xpc_request_check_requirement(oa_xpc_request *r,
                                               const char *requirement,
                                               int32_t *status) {
  if (!r || !r->message || !requirement || !requirement[0] || !status)
    return OA_XPC_INVALID_ARGUMENT;
  *status = errSecCSReqFailed;
  CFStringRef text =
      CFStringCreateWithCString(NULL, requirement, kCFStringEncodingUTF8);
  if (!text)
    return OA_XPC_SYSTEM;
  SecRequirementRef req = NULL;
  OSStatus st = SecRequirementCreateWithString(text, kSecCSDefaultFlags, &req);
  CFRelease(text);
  if (st != errSecSuccess || !req) {
    *status = st;
    return OA_XPC_SYSTEM;
  }
  SecCodeRef code = NULL;
  st = SecCodeCreateWithXPCMessage(r->message, kSecCSDefaultFlags, &code);
  if (st != errSecSuccess || !code) {
    CFRelease(req);
    *status = st;
    return OA_XPC_UNTRUSTED;
  }
  st = SecCodeCheckValidity(code, kSecCSDefaultFlags, req);
  CFRelease(code);
  CFRelease(req);
  *status = st;
  return OA_XPC_OK;
}
static oa_xpc_status process_security_status(OSStatus status,
                                             int32_t *security_status) {
  *security_status = status;
  if (status == errSecSuccess)
    return OA_XPC_OK;
  if (status == errSecCSNoSuchCode)
    return OA_XPC_OCCURRENCE_ENDED;
  return OA_XPC_SYSTEM;
}
oa_xpc_status oa_xpc_process_check(oa_xpc_process *p, int32_t *status) {
  if (!p || !p->code || !status)
    return OA_XPC_INVALID_ARGUMENT;
  return process_security_status(
      SecCodeCheckValidity(p->code, kSecCSDefaultFlags, NULL), status);
}
oa_xpc_status oa_xpc_request_retain_process(oa_xpc_request *r,
                                            oa_xpc_process **out,
                                            int32_t *status) {
  if (!r || !out || !status)
    return OA_XPC_INVALID_ARGUMENT;
  *out = NULL;
  *status = errSecSuccess;
  if (!oa_xpc_request_active(r))
    return OA_XPC_CLOSED;
  if (!r->message || !r->identity.message_code_valid ||
      !r->identity.connection_principal_message_coherent)
    return OA_XPC_UNTRUSTED;
  SecCodeRef code = NULL;
  oa_xpc_status result = process_security_status(
      SecCodeCreateWithXPCMessage(r->message, kSecCSDefaultFlags, &code), status);
  if (result != OA_XPC_OK || !code) {
    if (code)
      CFRelease(code);
    if (result == OA_XPC_OK)
      *status = errSecInternalComponent;
    return result == OA_XPC_OK ? OA_XPC_SYSTEM : result;
  }
  result = process_security_status(
      SecCodeCheckValidity(code, kSecCSDefaultFlags, NULL), status);
  if (result != OA_XPC_OK || !oa_xpc_request_active(r)) {
    CFRelease(code);
    return result != OA_XPC_OK ? result : OA_XPC_CLOSED;
  }
  oa_xpc_process *p = calloc(1, sizeof(*p));
  if (!p) {
    CFRelease(code);
    *status = errSecAllocate;
    return OA_XPC_SYSTEM;
  }
  p->code = code;
  *out = p;
  return OA_XPC_OK;
}
oa_xpc_status oa_xpc_process_retain(oa_xpc_process *p, oa_xpc_process **out,
                                    int32_t *status) {
  if (!out || !status)
    return OA_XPC_INVALID_ARGUMENT;
  *out = NULL;
  oa_xpc_status result = oa_xpc_process_check(p, status);
  if (result != OA_XPC_OK)
    return result;
  oa_xpc_process *copy = calloc(1, sizeof(*copy));
  if (!copy) {
    *status = errSecAllocate;
    return OA_XPC_SYSTEM;
  }
  copy->code = (SecCodeRef)CFRetain(p->code);
  *out = copy;
  return OA_XPC_OK;
}
void oa_xpc_process_free(oa_xpc_process *p) {
  if (p) {
    if (p->code)
      CFRelease(p->code);
    free(p);
  }
}
/* The message a reply answers, retained, or NULL when none awaits one. A
   request in parts answers its awaiting message once. */
/* The answer to r, to be filled and passed to send_answer: a reply to its
   message, or for a request in parts a dictionary of the answer's fields
   (*fields set), which send_answer gives to the message awaiting one or, when
   none awaits, to the request's next message. */
static xpc_object_t reply_to(oa_xpc_request *r, int *fields) {
  *fields = r->continued;
  if (r->continued)
    return xpc_dictionary_create(NULL, NULL, 0);
  return r->message ? xpc_dictionary_create_reply(r->message) : NULL;
}
static xpc_object_t answer_from(xpc_object_t message, xpc_object_t fields) {
  xpc_object_t q = xpc_dictionary_create_reply(message);
  if (q)
    xpc_dictionary_apply(fields, ^bool(const char *key, xpc_object_t value) {
      xpc_dictionary_set_value(q, key, value);
      return true;
    });
  return q;
}
static void send_answer(oa_xpc_request *r, xpc_object_t q, int fields) {
  if (fields) {
    xpc_object_t m = NULL;
    pthread_mutex_lock(&r->part_mutex);
    if (r->awaiting && r->message) {
      m = xpc_retain(r->message);
      r->awaiting = 0;
    } else if (!r->deferred) {
      r->deferred = xpc_retain(q);
    }
    pthread_mutex_unlock(&r->part_mutex);
    xpc_object_t fields_object = q;
    q = m ? answer_from(m, fields_object) : NULL;
    if (m)
      xpc_release(m);
    xpc_release(fields_object);
    if (!q)
      return;
  }
  xpc_connection_send_message(r->remote, q);
  xpc_release(q);
}
oa_xpc_status oa_xpc_request_reply(oa_xpc_request *r, const void *b, size_t n) {
  if (!r || (!b && n) || atomic_load(&r->closed) ||
      atomic_exchange(&r->replied, 1))
    return OA_XPC_INVALID_ARGUMENT;
  int fields;
  xpc_object_t q = reply_to(r, &fields);
  if (!q)
    return OA_XPC_CLOSED;
  xpc_dictionary_set_string(q, "status", "ok");
  if (!r->one_way)
    xpc_dictionary_set_data(q, "frame", b, n);
  xpc_dictionary_set_string(q, "generation", r->generation);
  send_answer(r, q, fields);
  dispatch_semaphore_signal(r->done);
  return OA_XPC_OK;
}
oa_xpc_status oa_xpc_request_refuse_unmet_proof(oa_xpc_request *r,
                                                uint8_t attribute,
                                                uint8_t required) {
  if (!r || attribute > 5 || required > 8 ||
      ((attribute == 0) != (required == 0)))
    return OA_XPC_INVALID_ARGUMENT;
  if (atomic_load(&r->closed) || atomic_exchange(&r->replied, 1))
    return OA_XPC_CLOSED;
  int fields;
  xpc_object_t q = reply_to(r, &fields);
  if (!q)
    return OA_XPC_CLOSED;
  xpc_dictionary_set_string(q, "status", "refused");
  xpc_dictionary_set_string(q, "reason", "unmet_proof");
  xpc_dictionary_set_uint64(q, "proof_attribute", attribute);
  xpc_dictionary_set_uint64(q, "proof_required", required);
  xpc_dictionary_set_string(q, "generation", r->generation);
  send_answer(r, q, fields);
  dispatch_semaphore_signal(r->done);
  return OA_XPC_OK;
}
oa_xpc_status oa_xpc_request_wait(oa_xpc_request *r, uint64_t d,
                                  oa_xpc_cancel *c) {
  if (!r)
    return OA_XPC_INVALID_ARGUMENT;
  return deadline_wait(r->done, d, c);
}
uint8_t oa_xpc_request_active(oa_xpc_request *r) {
  return r && !atomic_load(&r->closed);
}
void oa_xpc_request_cancel(oa_xpc_request *r) {
  if (!r || atomic_exchange(&r->closed, 1))
    return;
  if (r->continued) {
    pthread_mutex_lock(&r->part_mutex);
    pthread_cond_broadcast(&r->part_ready);
    pthread_mutex_unlock(&r->part_mutex);
  }
  if (!atomic_exchange(&r->replied, 1) && r->remote) {
    int fields;
    xpc_object_t q = reply_to(r, &fields);
    if (q) {
      xpc_dictionary_set_string(q, "status", r->one_way ? "ok" : "closed");
      xpc_dictionary_set_string(q, "generation", r->generation);
      send_answer(r, q, fields);
    }
  }
  dispatch_semaphore_signal(r->done);
}
void oa_xpc_request_free(oa_xpc_request *r) {
  if (!r)
    return;
  oa_xpc_request_cancel(r);
  oa_xpc_listener *l = r->listener;
  if (l) {
    pthread_mutex_lock(&l->mutex);
    oa_xpc_request **at = &l->active_requests;
    while (*at && *at != r)
      at = &(*at)->active_next;
    int found = *at == r;
    if (found)
      *at = r->active_next;
    if (found)
      l->active_request_count--;
    r->listener = NULL;
    pthread_mutex_unlock(&l->mutex);
    listener_release(l);
  }
  request_unref(r);
}
static void request_unref(oa_xpc_request *r) {
  if (atomic_fetch_sub(&r->refs, 1) != 1)
    return;
  if (r->continued) {
    pthread_cond_destroy(&r->part_ready);
    pthread_mutex_destroy(&r->part_mutex);
  }
  if (r->deferred)
    xpc_release(r->deferred);
  if (r->message)
    xpc_release(r->message);
  if (r->remote)
    xpc_release(r->remote);
  free(r->bytes);
#if !OS_OBJECT_USE_OBJC
  dispatch_release(r->done);
#endif
  free(r);
}

/* Puts the next part, or the ending message when final, before the request's
   reader. Returns 0 when the request takes no more: the message is then
   answered closed, or refused when it broke the order. */
static int offer_part(oa_xpc_request *r, xpc_object_t event,
                      const void *bytes, size_t length, int final) {
  pthread_mutex_lock(&r->part_mutex);
  xpc_object_t deferred = r->deferred;
  r->deferred = NULL;
  if (deferred) {
    /* The handler answered while no message awaited it: this message
       receives the answer, and the request takes no more. */
    pthread_mutex_unlock(&r->part_mutex);
    xpc_object_t q = answer_from(event, deferred);
    xpc_release(deferred);
    if (q) {
      xpc_connection_send_message(r->remote, q);
      xpc_release(q);
    }
    return 0;
  }
  int ok = !atomic_load(&r->closed) && !r->part_offered && !r->request_done;
  if (ok) {
    if (r->message)
      xpc_release(r->message);
    r->message = xpc_retain(event);
    r->part = bytes;
    r->part_length = length;
    r->part_read = 0;
    r->part_offered = r->awaiting = 1;
    r->part_final = (uint8_t)final;
    if (final)
      r->one_way = xpc_dictionary_get_bool(event, "one_way");
    pthread_cond_broadcast(&r->part_ready);
  }
  int broke = !ok && !atomic_load(&r->closed);
  pthread_mutex_unlock(&r->part_mutex);
  if (!ok) {
    xpc_object_t q = xpc_dictionary_create_reply(event);
    if (q) {
      xpc_dictionary_set_string(q, "status", broke ? "refused" : "closed");
      xpc_dictionary_set_string(q, "generation", r->generation);
      xpc_connection_send_message(r->remote, q);
      xpc_release(q);
    }
    if (broke)
      oa_xpc_request_cancel(r);
  }
  return ok;
}
uint8_t oa_xpc_request_continued(oa_xpc_request *r) {
  return r && r->continued;
}
oa_xpc_status oa_xpc_request_read(oa_xpc_request *r, void *buffer,
                                  size_t capacity, uint64_t deadline,
                                  size_t *read, uint8_t *end) {
  if (!r || !r->continued || !read || !end || (!buffer && capacity))
    return OA_XPC_INVALID_ARGUMENT;
  *read = 0;
  *end = 0;
  pthread_mutex_lock(&r->part_mutex);
  for (;;) {
    if (r->request_done) {
      *end = 1;
      break;
    }
    if (atomic_load(&r->closed)) {
      pthread_mutex_unlock(&r->part_mutex);
      return OA_XPC_CLOSED;
    }
    if (r->part_offered && r->part_read < r->part_length) {
      size_t n = r->part_length - r->part_read;
      if (n > capacity)
        n = capacity;
      memcpy(buffer, r->part + r->part_read, n);
      r->part_read += n;
      *read = n;
      break;
    }
    if (r->part_offered && r->part_final) {
      r->request_done = 1;
      continue;
    }
    if (r->part_offered && r->awaiting) {
      /* The part is read: its answer asks the sender for the next. */
      xpc_object_t q = xpc_dictionary_create_reply(r->message);
      r->awaiting = 0;
      if (q) {
        xpc_dictionary_set_string(q, "status", "continue");
        xpc_dictionary_set_string(q, "generation", r->generation);
        xpc_connection_send_message(r->remote, q);
        xpc_release(q);
      }
    }
    r->part_offered = 0;
    uint64_t now = oa_xpc_now_ns();
    if (deadline && now >= deadline) {
      pthread_mutex_unlock(&r->part_mutex);
      return OA_XPC_TIMEOUT;
    }
    cond_deadline_wait(&r->part_ready, &r->part_mutex, deadline);
  }
  pthread_mutex_unlock(&r->part_mutex);
  return OA_XPC_OK;
}
oa_xpc_status oa_xpc_request_refuse_too_large(oa_xpc_request *r) {
  if (!r)
    return OA_XPC_INVALID_ARGUMENT;
  if (atomic_load(&r->closed) || atomic_exchange(&r->replied, 1))
    return OA_XPC_CLOSED;
  int fields;
  xpc_object_t q = reply_to(r, &fields);
  if (!q)
    return OA_XPC_CLOSED;
  xpc_dictionary_set_string(q, "status", "refused");
  xpc_dictionary_set_string(q, "reason", "too_large");
  xpc_dictionary_set_string(q, "generation", r->generation);
  send_answer(r, q, fields);
  dispatch_semaphore_signal(r->done);
  return OA_XPC_OK;
}
void oa_xpc_listener_answer_capabilities(oa_xpc_listener *l,
                                         uint64_t capabilities,
                                         uint8_t parts) {
  if (!l)
    return;
  atomic_store(&l->capabilities, capabilities);
  atomic_store(&l->parts, parts ? 1 : 0);
}

/* Client implementation follows the same content-free bootstrap protocol. */
struct reply_wait {
  dispatch_semaphore_t sem;
  xpc_object_t reply;
  atomic_uint refs;
  atomic_uchar broken;
  reply_wait *next;
};
static oa_xpc_waits *waits_create(void) {
  oa_xpc_waits *ws = calloc(1, sizeof(*ws));
  if (ws) {
    pthread_mutex_init(&ws->mutex, NULL);
    atomic_init(&ws->refs, 1);
  }
  return ws;
}
static oa_xpc_waits *waits_retain(oa_xpc_waits *ws) {
  atomic_fetch_add(&ws->refs, 1);
  return ws;
}
static void waits_release(oa_xpc_waits *ws) {
  if (ws && atomic_fetch_sub(&ws->refs, 1) == 1) {
    pthread_mutex_destroy(&ws->mutex);
    free(ws);
  }
}
/* The connection is gone: every call in flight on it ends now. */
static void waits_break(oa_xpc_waits *ws) {
  pthread_mutex_lock(&ws->mutex);
  atomic_store(&ws->broken, 1);
  for (reply_wait *w = ws->pending; w; w = w->next) {
    atomic_store(&w->broken, 1);
    dispatch_semaphore_signal(w->sem);
  }
  pthread_mutex_unlock(&ws->mutex);
}
/* One client connection's event handler: an invalid or interrupted
   connection breaks the client's calls, and the final invalid event drops
   the handler's reference. */
static void watch_connection(xpc_connection_t c, oa_xpc_waits *ws) {
  waits_retain(ws);
  xpc_connection_set_event_handler(c, ^(xpc_object_t e) {
    if (e == XPC_ERROR_CONNECTION_INVALID ||
        e == XPC_ERROR_CONNECTION_INTERRUPTED)
      waits_break(ws);
    if (e == XPC_ERROR_CONNECTION_INVALID)
      waits_release(ws);
  });
}
static void reply_wait_release(reply_wait *w) {
  if (atomic_fetch_sub(&w->refs, 1) == 1) {
    if (w->reply)
      xpc_release(w->reply);
#if !OS_OBJECT_USE_OBJC
    dispatch_release(w->sem);
#endif
    free(w);
  }
}
static xpc_object_t send_wait(xpc_connection_t c, xpc_object_t m, uint64_t d,
                              oa_xpc_cancel *k, oa_xpc_waits *ws,
                              oa_xpc_status *out, uint8_t *did_send) {
  *did_send = 0;
  if (cancelled(k)) {
    *out = OA_XPC_CANCELLED;
    return NULL;
  }
  if (d && oa_xpc_now_ns() >= d) {
    *out = OA_XPC_TIMEOUT;
    return NULL;
  }
  reply_wait *w = calloc(1, sizeof(*w));
  if (!w) {
    *out = OA_XPC_SYSTEM;
    return NULL;
  }
  w->sem = dispatch_semaphore_create(0);
  atomic_init(&w->refs, 2);
  if (ws) {
    pthread_mutex_lock(&ws->mutex);
    int broken = atomic_load(&ws->broken);
    if (!broken) {
      w->next = ws->pending;
      ws->pending = w;
    }
    pthread_mutex_unlock(&ws->mutex);
    if (broken) {
      atomic_store(&w->refs, 1);
      reply_wait_release(w);
      *out = OA_XPC_CLOSED;
      return NULL;
    }
  }
  xpc_connection_send_message_with_reply(
      c, m, dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^(xpc_object_t r) {
        w->reply = xpc_retain(r);
        dispatch_semaphore_signal(w->sem);
        reply_wait_release(w);
      });
  *did_send = 1;
  *out = (oa_xpc_status)deadline_wait(w->sem, d, k);
  if (ws) {
    pthread_mutex_lock(&ws->mutex);
    reply_wait **at = &ws->pending;
    while (*at && *at != w)
      at = &(*at)->next;
    if (*at)
      *at = w->next;
    pthread_mutex_unlock(&ws->mutex);
  }
  xpc_object_t reply = NULL;
  if (*out == OA_XPC_OK && atomic_load(&w->broken)) {
    *out = OA_XPC_CLOSED;
  } else if (*out == OA_XPC_OK && w->reply &&
      xpc_get_type(w->reply) == XPC_TYPE_ERROR) {
#if __MAC_OS_X_VERSION_MAX_ALLOWED >= 120000
    int peer_requirement_failed = 0;
    if (__builtin_available(macOS 12.0, *)) {
      peer_requirement_failed =
          w->reply == XPC_ERROR_PEER_CODE_SIGNING_REQUIREMENT;
    }
    if (peer_requirement_failed)
      *out = OA_XPC_UNTRUSTED;
    else
#endif
      *out = (w->reply == XPC_ERROR_CONNECTION_INVALID ||
              w->reply == XPC_ERROR_CONNECTION_INTERRUPTED)
                 ? OA_XPC_CLOSED
                 : OA_XPC_SYSTEM;
  } else if (*out == OA_XPC_OK && w->reply) {
    reply = xpc_retain(w->reply);
  }
  reply_wait_release(w);
  return reply;
}
static char *static_requirement(const char *path) {
  CFURLRef u = CFURLCreateFromFileSystemRepresentation(
      NULL, (const UInt8 *)path, strlen(path), 0);
  SecStaticCodeRef c = NULL;
  SecRequirementRef r = NULL;
  CFStringRef s = NULL;
  char *out = NULL;
  if (u &&
      SecStaticCodeCreateWithPath(u, kSecCSDefaultFlags, &c) == errSecSuccess &&
      SecStaticCodeCheckValidity(c, kSecCSDefaultFlags, NULL) ==
          errSecSuccess &&
      SecCodeCopyDesignatedRequirement(c, kSecCSDefaultFlags, &r) ==
          errSecSuccess &&
      SecRequirementCopyString(r, kSecCSDefaultFlags, &s) == errSecSuccess) {
    CFIndex n = CFStringGetMaximumSizeForEncoding(CFStringGetLength(s),
                                                  kCFStringEncodingUTF8) +
                1;
    out = malloc((size_t)n);
    if (out && !CFStringGetCString(s, out, n, kCFStringEncodingUTF8)) {
      free(out);
      out = NULL;
    }
  }
  if (s)
    CFRelease(s);
  if (r)
    CFRelease(r);
  if (c)
    CFRelease(c);
  if (u)
    CFRelease(u);
  return out;
}
static oa_xpc_status client_start(const char *service, xpc_endpoint_t handed,
                                  const char *program, const char *publisher,
                                  uint32_t euid, size_t max, uint64_t d,
                                  oa_xpc_cancel *k, oa_xpc_client **out,
                                  char *why, size_t why_len);
static oa_xpc_status set_requirement(xpc_connection_t c, const char *r) {
  if (__builtin_available(macOS 12.0, *))
    return xpc_connection_set_peer_code_signing_requirement(c, r) == 0
               ? OA_XPC_OK
               : OA_XPC_UNTRUSTED;
  return OA_XPC_UNAVAILABLE;
}
oa_xpc_status oa_xpc_client_open(const char *service, const char *program,
                                 uint32_t euid, size_t max, uint64_t d,
                                 oa_xpc_cancel *k, oa_xpc_client **out,
                                 char *why, size_t why_len) {
  if (!valid_service_name(service) || !program || !*program || !out)
    return OA_XPC_INVALID_ARGUMENT;
  return client_start(service, NULL, program, NULL, euid, max, d, k, out, why,
                      why_len);
}
oa_xpc_status oa_xpc_client_open_requiring(const char *service,
                                           const char *program,
                                           const char *publisher, uint32_t euid,
                                           size_t max, uint64_t d,
                                           oa_xpc_cancel *k,
                                           oa_xpc_client **out, char *why,
                                           size_t why_len) {
  if (!valid_service_name(service) || !program || !*program || !publisher ||
      !*publisher || !out)
    return OA_XPC_INVALID_ARGUMENT;
  return client_start(service, NULL, program, publisher, euid, max, d, k, out,
                      why, why_len);
}
/* The designated requirement of the file at path, joined with publisher
   when one is given. */
static char *joined_requirement(const char *path, const char *publisher) {
  char *designated = static_requirement(path);
  if (!designated || !publisher)
    return designated;
  size_t n = strlen(designated) + strlen(publisher) + 16;
  char *out = malloc(n);
  if (out)
    snprintf(out, n, "(%s) and (%s)", designated, publisher);
  free(designated);
  return out;
}
/* One client bootstrap for a Mach service name or a handed-off endpoint. */
static oa_xpc_status client_start(const char *service, xpc_endpoint_t handed,
                                  const char *program, const char *publisher,
                                  uint32_t euid, size_t max, uint64_t d,
                                  oa_xpc_cancel *k, oa_xpc_client **out,
                                  char *why, size_t why_len) {
  char resolved[PATH_MAX];
  if (!realpath(program, resolved))
    return OA_XPC_UNTRUSTED;
  oa_xpc_client *c = calloc(1, sizeof(*c));
  if (!c)
    return OA_XPC_SYSTEM;
  c->expected_path = strdup(resolved);
  c->expected_euid = euid;
  c->max_reply = max;
  c->requirement = joined_requirement(resolved, publisher);
  c->waits = waits_create();
  c->queue = dispatch_queue_create("org.openabstractions.xpc.client",
                                   DISPATCH_QUEUE_SERIAL);
  c->bootstrap = handed ? xpc_connection_create_from_endpoint(handed)
                        : xpc_connection_create_mach_service(service, c->queue, 0);
  if (handed && c->bootstrap)
    xpc_connection_set_target_queue(c->bootstrap, c->queue);
  if (!c->expected_path || !c->requirement || !c->waits || !c->queue ||
      !c->bootstrap) {
    oa_xpc_client_free(c);
    return OA_XPC_UNTRUSTED;
  }
  oa_xpc_status requirement_status =
      set_requirement(c->bootstrap, c->requirement);
  if (requirement_status != OA_XPC_OK) {
    oa_xpc_client_free(c);
    return requirement_status;
  }
  watch_connection(c->bootstrap, c->waits);
  c->bootstrap_watched = 1;
  xpc_connection_activate(c->bootstrap);
  char challenge[80];
  snprintf(challenge, sizeof(challenge), "%d-%08x%08x", getpid(), arc4random(),
           arc4random());
  xpc_object_t hello = xpc_dictionary_create(NULL, NULL, 0);
  xpc_dictionary_set_string(hello, "kind", "bootstrap");
  xpc_dictionary_set_string(hello, "challenge", challenge);
  xpc_dictionary_set_uint64(hello, "protocol", OA_PROTOCOL);
  oa_xpc_status st;
  uint8_t did_send = 0;
  xpc_object_t reply =
      send_wait(c->bootstrap, hello, d, k, c->waits, &st, &did_send);
  (void)did_send;
  xpc_release(hello);
  if (!reply) {
    oa_xpc_client_free(c);
    return st;
  }
  if (validate_expected(reply, c->expected_path, c->expected_euid,
                        &c->server_pid, why, why_len) != OA_XPC_OK) {
    xpc_release(reply);
    oa_xpc_client_free(c);
    return OA_XPC_UNTRUSTED;
  }
  const char *status = xpc_dictionary_get_string(reply, "status"),
             *echo = xpc_dictionary_get_string(reply, "challenge"),
             *gen = xpc_dictionary_get_string(reply, "generation");
  xpc_object_t endpoint = xpc_dictionary_get_value(reply, "endpoint");
  if (!status || strcmp(status, "ok") || !echo || strcmp(echo, challenge) ||
      !gen || !endpoint || xpc_get_type(endpoint) != XPC_TYPE_ENDPOINT) {
    int refused = status && strcmp(status, "refused") == 0;
    int busy = status && strcmp(status, "busy") == 0;
    xpc_release(reply);
    oa_xpc_client_free(c);
    return refused ? OA_XPC_UNTRUSTED : busy ? OA_XPC_SYSTEM : OA_XPC_PROTOCOL;
  }
  c->generation = strdup(gen);
  c->session = xpc_connection_create_from_endpoint(endpoint);
  xpc_object_t capabilities = xpc_dictionary_get_value(reply, "capabilities");
  if (capabilities && xpc_get_type(capabilities) == XPC_TYPE_UINT64)
    c->capabilities = xpc_uint64_get_value(capabilities);
  xpc_release(reply);
  if (!c->generation || !c->session) {
    oa_xpc_client_free(c);
    return OA_XPC_SYSTEM;
  }
  requirement_status = set_requirement(c->session, c->requirement);
  if (requirement_status != OA_XPC_OK) {
    oa_xpc_client_free(c);
    return requirement_status;
  }
  watch_connection(c->session, c->waits);
  c->session_watched = 1;
  xpc_connection_activate(c->session);
  *out = c;
  return OA_XPC_OK;
}
/* Reads one answer of the session and releases it. A part's answer is
   "continue", which sets *continued; any other answer is the call's own: "ok"
   with its frame, a refusal or "closed". */
static oa_xpc_status client_answer(oa_xpc_client *c, xpc_object_t r, uint8_t one,
                                   int part, int *continued, void **reply,
                                   size_t *rn, uint8_t *proof_attribute,
                                   uint8_t *proof_required) {
  int32_t reply_pid = 0;
  int32_t pinned = atomic_load(&c->pinned_pid);
  if (validate_expected(r, c->expected_path, c->expected_euid, &reply_pid,
                        NULL, 0) !=
          OA_XPC_OK ||
      (pinned && reply_pid != pinned)) {
    xpc_release(r);
    return OA_XPC_UNTRUSTED;
  }
  const char *status = xpc_dictionary_get_string(r, "status"),
             *reply_generation = xpc_dictionary_get_string(r, "generation");
  if (status && strcmp(status, "refused") == 0) {
    const char *reason = xpc_dictionary_get_string(r, "reason");
    if (reason && strcmp(reason, "unmet_proof") == 0) {
      xpc_object_t attribute_value = xpc_dictionary_get_value(r, "proof_attribute");
      xpc_object_t required_value = xpc_dictionary_get_value(r, "proof_required");
      uint64_t attribute = xpc_dictionary_get_uint64(r, "proof_attribute");
      uint64_t required = xpc_dictionary_get_uint64(r, "proof_required");
      if (!reply_generation || strcmp(reply_generation, c->generation) ||
          !attribute_value || xpc_get_type(attribute_value) != XPC_TYPE_UINT64 ||
          !required_value || xpc_get_type(required_value) != XPC_TYPE_UINT64 ||
          attribute > 5 || required > 8 || ((attribute == 0) != (required == 0))) {
        xpc_release(r);
        return OA_XPC_PROTOCOL;
      }
      if (proof_attribute)
        *proof_attribute = (uint8_t)attribute;
      if (proof_required)
        *proof_required = (uint8_t)required;
      xpc_release(r);
      return OA_XPC_CALLER_PROOF_UNMET;
    }
    int too_large = reason && strcmp(reason, "too_large") == 0;
    xpc_release(r);
    return too_large ? OA_XPC_TOO_LARGE : OA_XPC_UNTRUSTED;
  }
  if (status && strcmp(status, "busy") == 0) {
    xpc_release(r);
    return OA_XPC_SYSTEM;
  }
  if (status && strcmp(status, "closed") == 0) {
    xpc_release(r);
    return OA_XPC_CLOSED;
  }
  if (part && status && strcmp(status, "continue") == 0) {
    int taken = reply_generation && strcmp(reply_generation, c->generation) == 0 &&
                !xpc_dictionary_get_value(r, "frame");
    xpc_release(r);
    *continued = taken;
    return taken ? OA_XPC_OK : OA_XPC_PROTOCOL;
  }
  if (!status || strcmp(status, "ok") || !reply_generation ||
      strcmp(reply_generation, c->generation)) {
    xpc_release(r);
    return OA_XPC_PROTOCOL;
  }
  size_t len = 0;
  const void *p = xpc_dictionary_get_data(r, "frame", &len);
  if (one) {
    xpc_release(r);
    return p ? OA_XPC_PROTOCOL : OA_XPC_OK;
  }
  if (!p || len > c->max_reply) {
    xpc_release(r);
    return p ? OA_XPC_INVALID_ARGUMENT : OA_XPC_PROTOCOL;
  }
  void *copy = malloc(len ? len : 1);
  if (!copy) {
    xpc_release(r);
    return OA_XPC_SYSTEM;
  }
  memcpy(copy, p, len);
  xpc_release(r);
  *reply = copy;
  *rn = len;
  return OA_XPC_OK;
}
/* Sends one message of a call and reads its answer: the ordinary call
   message, or with token a request in parts' part or ending message
   (IPC-S13). A part answered with the call's own answer sets *answered. */
static oa_xpc_status client_message(oa_xpc_client *c, const char *token,
                                    int part, const void *b, size_t n,
                                    uint8_t one, uint64_t d, oa_xpc_cancel *k,
                                    size_t *sent, uint8_t *answered,
                                    void **reply, size_t *rn,
                                    uint8_t *proof_attribute,
                                    uint8_t *proof_required) {
  if (!c || (!b && n) || !sent || !reply || !rn)
    return OA_XPC_INVALID_ARGUMENT;
  *sent = 0;
  *reply = NULL;
  *rn = 0;
  if (answered)
    *answered = 0;
  if (proof_attribute)
    *proof_attribute = 0;
  if (proof_required)
    *proof_required = 0;
  if (atomic_load(&c->closed))
    return OA_XPC_CLOSED;
  xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
  xpc_dictionary_set_string(m, "generation", c->generation);
  xpc_dictionary_set_data(m, "frame", b, n);
  if (part)
    xpc_dictionary_set_bool(m, "part", 1);
  else
    xpc_dictionary_set_bool(m, "one_way", one != 0);
  if (token)
    xpc_dictionary_set_string(m, "request", token);
  oa_xpc_status st;
  uint8_t did_send = 0;
  xpc_object_t r = send_wait(c->session, m, d, k, c->waits, &st, &did_send);
  if (did_send)
    *sent = n;
  xpc_release(m);
  if (!r)
    return st;
  int continued = 0;
  st = client_answer(c, r, one, part, &continued, reply, rn, proof_attribute,
                     proof_required);
  if (part && !continued && answered)
    *answered = 1;
  return st;
}
oa_xpc_status oa_xpc_client_call(oa_xpc_client *c, const void *b, size_t n,
                                 uint8_t one, uint64_t d, oa_xpc_cancel *k,
                                 size_t *sent, void **reply, size_t *rn,
                                 uint8_t *proof_attribute,
                                 uint8_t *proof_required) {
  return client_message(c, NULL, 0, b, n, one, d, k, sent, NULL, reply, rn,
                        proof_attribute, proof_required);
}
uint64_t oa_xpc_client_capabilities(oa_xpc_client *c) {
  return c ? c->capabilities : 0;
}
void oa_xpc_request_token(char token[17]) {
  snprintf(token, 17, "%08x%08x", arc4random(), arc4random());
}
oa_xpc_status oa_xpc_client_send_part(oa_xpc_client *c, const char *token,
                                      const void *b, size_t n, uint8_t one,
                                      uint64_t d, oa_xpc_cancel *k,
                                      uint8_t *answered, void **reply,
                                      size_t *rn, uint8_t *proof_attribute,
                                      uint8_t *proof_required) {
  size_t sent = 0;
  if (!token || !answered)
    return OA_XPC_INVALID_ARGUMENT;
  oa_xpc_status st = client_message(c, token, 1, b, n, one, d, k, &sent,
                                    answered, reply, rn, proof_attribute,
                                    proof_required);
  /* A sender that stops cancels its session: the handler takes nothing of
     the request (IPC-S13). */
  if (st != OA_XPC_OK)
    oa_xpc_client_close(c);
  return st;
}
oa_xpc_status oa_xpc_client_end_parts(oa_xpc_client *c, const char *token,
                                      const void *b, size_t n, uint8_t one,
                                      uint64_t d, oa_xpc_cancel *k,
                                      size_t *sent, void **reply, size_t *rn,
                                      uint8_t *proof_attribute,
                                      uint8_t *proof_required) {
  if (!token)
    return OA_XPC_INVALID_ARGUMENT;
  return client_message(c, token, 0, b, n, one, d, k, sent, NULL, reply, rn,
                        proof_attribute, proof_required);
}
oa_xpc_status oa_xpc_client_call_parts(oa_xpc_client *c, const void *b,
                                       size_t n, size_t part, uint8_t one,
                                       uint64_t d, oa_xpc_cancel *k,
                                       size_t *sent, void **reply, size_t *rn,
                                       uint8_t *proof_attribute,
                                       uint8_t *proof_required) {
  if (!c || !b || !part || n <= part || !sent || !reply || !rn)
    return OA_XPC_INVALID_ARGUMENT;
  char token[17];
  oa_xpc_request_token(token);
  const unsigned char *at = b;
  size_t left = n, last = 0;
  *sent = 0;
  for (; left > part; at += part, left -= part) {
    uint8_t answered = 0;
    oa_xpc_status st = oa_xpc_client_send_part(c, token, at, part, one, d, k,
                                               &answered, reply, rn,
                                               proof_attribute, proof_required);
    if (st != OA_XPC_OK || answered)
      return st;
    *sent += part;
  }
  oa_xpc_status st = oa_xpc_client_end_parts(c, token, at, left, one, d, k,
                                             &last, reply, rn, proof_attribute,
                                             proof_required);
  *sent += last;
  return st;
}
int32_t oa_xpc_client_server_pid(oa_xpc_client *c) {
  return c ? c->server_pid : 0;
}
void oa_xpc_client_pin_server(oa_xpc_client *c) {
  if (c)
    atomic_store(&c->pinned_pid, c->server_pid);
}
void oa_xpc_client_close(oa_xpc_client *c) {
  if (!c || atomic_exchange(&c->closed, 1))
    return;
  /* A watched connection keeps its handler: the final invalid event ends
     any call still in flight and drops the handler's reference. */
  if (c->session && c->session_watched)
    xpc_connection_cancel(c->session);
  else if (c->session)
    cancel_with_noop_handler(c->session);
  if (c->bootstrap && c->bootstrap_watched)
    xpc_connection_cancel(c->bootstrap);
  else if (c->bootstrap)
    cancel_with_noop_handler(c->bootstrap);
}
void oa_xpc_client_free(oa_xpc_client *c) {
  if (!c)
    return;
  oa_xpc_client_close(c);
  if (c->session)
    xpc_release(c->session);
  if (c->bootstrap)
    xpc_release(c->bootstrap);
#if !OS_OBJECT_USE_OBJC
  if (c->queue)
    dispatch_release(c->queue);
#endif
  free(c->generation);
  free(c->expected_path);
  free(c->requirement);
  waits_release(c->waits);
  free(c);
}
void oa_xpc_bytes_free(void *b) { free(b); }

/* Provider side of the handoff (macOS ruling A4). The listener is bound to
   the parent process under this effective user before its endpoint leaves,
   and the runtime's reply must come from that same process. */
oa_xpc_status oa_xpc_listener_handoff(oa_xpc_listener *l, const char *service,
                                      const char *id, uint64_t d,
                                      oa_xpc_cancel *k) {
  if (!l || !l->anonymous || !valid_service_name(service) ||
      !valid_handoff_id(id))
    return OA_XPC_INVALID_ARGUMENT;
  pid_t parent = getppid();
  if (parent <= 1)
    return OA_XPC_UNTRUSTED;
  l->bound_euid = geteuid();
  atomic_store(&l->bound_pid, parent);
  xpc_endpoint_t endpoint = xpc_endpoint_create(l->bootstrap);
  dispatch_queue_t queue = dispatch_queue_create(
      "org.openabstractions.xpc.handoff", DISPATCH_QUEUE_SERIAL);
  xpc_connection_t runtime =
      queue ? xpc_connection_create_mach_service(service, queue, 0) : NULL;
  if (!endpoint || !runtime) {
    if (endpoint)
      xpc_release(endpoint);
    if (runtime)
      xpc_release(runtime);
#if !OS_OBJECT_USE_OBJC
    if (queue)
      dispatch_release(queue);
#endif
    return OA_XPC_SYSTEM;
  }
  xpc_connection_set_event_handler(runtime, ^(xpc_object_t e) {
    (void)e;
  });
  xpc_connection_activate(runtime);
  xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
  xpc_dictionary_set_string(m, "kind", "handoff");
  xpc_dictionary_set_uint64(m, "protocol", OA_PROTOCOL);
  xpc_dictionary_set_string(m, "id", id);
  xpc_dictionary_set_value(m, "endpoint", endpoint);
  oa_xpc_status st;
  uint8_t did_send = 0;
  xpc_object_t reply = send_wait(runtime, m, d, k, NULL, &st, &did_send);
  xpc_release(m);
  xpc_release(endpoint);
  if (reply) {
    oa_xpc_request proof = {0};
    const char *status = xpc_dictionary_get_string(reply, "status");
    st = identify(reply, NULL, &proof);
    if (st == OA_XPC_OK && (!proof.identity.program_code ||
                            proof.identity.connection_pid != parent ||
                            proof.identity.connection_euid != geteuid()))
      st = OA_XPC_UNTRUSTED;
    if (st == OA_XPC_OK && (!status || strcmp(status, "ok")))
      st = status && strcmp(status, "refused") == 0 ? OA_XPC_UNTRUSTED
                                                     : OA_XPC_PROTOCOL;
    if (proof.message)
      xpc_release(proof.message);
    if (proof.remote)
      xpc_release(proof.remote);
    xpc_release(reply);
  }
  cancel_with_noop_handler(runtime);
  xpc_release(runtime);
#if !OS_OBJECT_USE_OBJC
  dispatch_release(queue);
#endif
  if (st != OA_XPC_OK)
    atomic_store(&l->bound_pid, -1);
  return st;
}

/* Runtime side: wait for the endpoint handed under id, require its sender to
   be the expected program and user, then bootstrap against it. */
oa_xpc_status oa_xpc_client_open_handoff(const char *id, const char *program,
                                         uint32_t euid, size_t max,
                                         uint64_t d, oa_xpc_cancel *k,
                                         oa_xpc_client **out, char *why,
                                         size_t why_len) {
  if (!valid_handoff_id(id) || !program || !*program || !out)
    return OA_XPC_INVALID_ARGUMENT;
  char resolved[PATH_MAX];
  if (!realpath(program, resolved))
    return OA_XPC_UNTRUSTED;
  oa_xpc_status st = OA_XPC_OK;
  xpc_endpoint_t endpoint = NULL;
  cancel_watch_cond(k, &handoff_mutex, &handoff_condition);
  pthread_mutex_lock(&handoff_mutex);
  for (;;) {
    oa_xpc_handoff *h = *find_handoff(id);
    if (!h || strcmp(h->program, resolved) || euid != geteuid()) {
      /* Only the runtime that drew the id, for the program it started. */
      st = OA_XPC_UNTRUSTED;
      break;
    }
    if (h->endpoint) {
      endpoint = xpc_retain(h->endpoint);
      break;
    }
    if (cancelled(k)) {
      st = OA_XPC_CANCELLED;
      break;
    }
    if (d && oa_xpc_now_ns() >= d) {
      st = OA_XPC_TIMEOUT;
      break;
    }
    cond_deadline_wait(&handoff_condition, &handoff_mutex, d);
  }
  pthread_mutex_unlock(&handoff_mutex);
  cancel_watch_cond(k, NULL, NULL);
  if (!endpoint)
    return st;
  st = client_start(NULL, endpoint, program, NULL, euid, max, d, k, out, why,
                    why_len);
  xpc_release(endpoint);
  return st;
}
