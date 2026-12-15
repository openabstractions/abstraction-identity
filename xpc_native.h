#ifndef OPENABSTRACTIONS_OA_XPC_H
#define OPENABSTRACTIONS_OA_XPC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum oa_xpc_status {
    OA_XPC_OK = 0,
    OA_XPC_CLOSED = 1,
    OA_XPC_TIMEOUT = 2,
    OA_XPC_CANCELLED = 3,
    OA_XPC_INVALID_ARGUMENT = 4,
    OA_XPC_UNTRUSTED = 5,
    OA_XPC_PROTOCOL = 6,
    OA_XPC_SYSTEM = 7,
    OA_XPC_UNAVAILABLE = 8,
    OA_XPC_CALLER_PROOF_UNMET = 9,
    /* Local retained-occurrence result; never encoded as a wire status. */
    OA_XPC_OCCURRENCE_ENDED = 10,
    /* The receiver refused a request in parts as too large (IPC-S13). */
    OA_XPC_TOO_LARGE = 11
} oa_xpc_status;

typedef struct oa_xpc_listener oa_xpc_listener;
typedef struct oa_xpc_request oa_xpc_request;
typedef struct oa_xpc_client oa_xpc_client;
typedef struct oa_xpc_cancel oa_xpc_cancel;
typedef struct oa_xpc_process oa_xpc_process;

/* Borrowed strings remain valid until the request is freed. Connection
   credentials and message code are separate evidence sources. */
typedef struct oa_xpc_identity {
    int32_t connection_pid;
    uint32_t connection_euid;
    uint32_t connection_egid;
    uint32_t message_pid;
    uint32_t message_pidversion;
    uint32_t message_audit_session;
    const char *message_path;
    const char *signing_identifier;
    const char *team_identifier;
    const char *cdhash;
    const char *signing_status;
    uint8_t message_code_valid;
    uint8_t connection_path_matches_message;
    uint8_t connection_principal_message_coherent;
    /* ID-M6: the message's code proves a program (hardened runtime, library
       validation, no debugger or dyld exceptions, and the requirement of the
       static code at its path). Otherwise program_refusal names the failed
       condition. */
    uint8_t program_code;
    const char *program_refusal;
} oa_xpc_identity;

int oa_xpc_self_cdhash(char *out, size_t size, char *why, size_t whysize);
const char *oa_xpc_error_text(oa_xpc_status status);
uint64_t oa_xpc_now_ns(void);
uint8_t oa_xpc_available(void);

oa_xpc_status oa_xpc_cancel_create(oa_xpc_cancel **out);
void oa_xpc_cancel_fire(oa_xpc_cancel *cancel);
void oa_xpc_cancel_free(oa_xpc_cancel *cancel);

oa_xpc_status oa_xpc_listener_open(const char *service, size_t max_frame,
                                   oa_xpc_listener **out);
oa_xpc_status oa_xpc_listener_next(oa_xpc_listener *listener,
                                   uint64_t deadline_ns,
                                   oa_xpc_cancel *cancel,
                                   oa_xpc_request **out);
void oa_xpc_listener_close(oa_xpc_listener *listener);

/* Provider handoff (macOS ruling A4). A provider opens an anonymous listener
   and hands its endpoint to the runtime's Mach service under a handoff id.
   The provider then admits only its parent process under its own effective
   user. The runtime accepts a handoff only for an id it expects and records
   the sender's audit-token identity. A handoff client requires that sender to
   be the expected program and user, then runs the ordinary bootstrap, which
   checks the server again on every reply. */
oa_xpc_status oa_xpc_listener_open_anonymous(size_t max_frame,
                                             oa_xpc_listener **out);
oa_xpc_status oa_xpc_listener_handoff(oa_xpc_listener *listener,
                                      const char *service, const char *id,
                                      uint64_t deadline_ns,
                                      oa_xpc_cancel *cancel);
oa_xpc_status oa_xpc_handoff_expect(const char *id, const char *program);
oa_xpc_status oa_xpc_handoff_started(const char *id, int32_t pid);
void oa_xpc_handoff_forget(const char *id);
oa_xpc_status oa_xpc_client_open_handoff(const char *id,
                                         const char *expected_program,
                                         uint32_t expected_euid,
                                         size_t max_reply,
                                         uint64_t deadline_ns,
                                         oa_xpc_cancel *cancel,
                                         oa_xpc_client **out,
                                         char *why, size_t why_len);
void oa_xpc_listener_free(oa_xpc_listener *listener);

oa_xpc_status oa_xpc_request_bytes(oa_xpc_request *request,
                                   const void **bytes, size_t *length);
oa_xpc_status oa_xpc_request_identity(oa_xpc_request *request,
                                      oa_xpc_identity *identity);
/* Checks the exact message's dynamic code against a code requirement string.
   OA_XPC_OK with *status errSecSuccess means the requirement holds. */
oa_xpc_status oa_xpc_request_check_requirement(oa_xpc_request *request,
                                               const char *requirement,
                                               int32_t *status);
oa_xpc_status oa_xpc_request_reply(oa_xpc_request *request,
                                   const void *bytes, size_t length);
oa_xpc_status oa_xpc_request_refuse_unmet_proof(oa_xpc_request *request,
                                                uint8_t attribute,
                                                uint8_t required);
oa_xpc_status oa_xpc_request_wait(oa_xpc_request *request,
                                  uint64_t deadline_ns,
                                  oa_xpc_cancel *cancel);
uint8_t oa_xpc_request_active(oa_xpc_request *request);

/* The listener answers capabilities, the generated words of the session
   hello (ipc IPC-S6), in its bootstrap reply. With parts set it takes
   requests in parts (IPC-S13), and its caller answers the generated
   capability_continued in capabilities. Such a request reaches the
   listener at its first part, with no bytes of its own. Each part and the
   ending message carry the call's "request" token; another call's message
   neither joins nor ends it. An answer given while no part awaits one goes
   to the request's next message.
   oa_xpc_request_read copies its parts in order, asking the sender for each
   next part once the last is read, and sets *end after the ending message's
   last byte. oa_xpc_request_refuse_too_large refuses it unread. */
void oa_xpc_listener_answer_capabilities(oa_xpc_listener *listener,
                                         uint64_t capabilities,
                                         uint8_t parts);
uint8_t oa_xpc_request_continued(oa_xpc_request *request);
oa_xpc_status oa_xpc_request_read(oa_xpc_request *request, void *buffer,
                                  size_t capacity, uint64_t deadline_ns,
                                  size_t *read, uint8_t *end);
oa_xpc_status oa_xpc_request_refuse_too_large(oa_xpc_request *request);
void oa_xpc_request_cancel(oa_xpc_request *request);
void oa_xpc_request_free(oa_xpc_request *request);

/* Acquire only from this active, validated message. The returned owner holds
   only its dynamic SecCodeRef, independently of the request/connection. Calls
   on one owner, including free, must be serialized by the Binding state. A
   retained occurrence never authenticates a later message. Security errors
   are returned separately; only errSecCSNoSuchCode means occurrence ended. */
oa_xpc_status oa_xpc_request_retain_process(oa_xpc_request *request,
                                            oa_xpc_process **out,
                                            int32_t *security_status);
oa_xpc_status oa_xpc_process_check(oa_xpc_process *process,
                                   int32_t *security_status);
oa_xpc_status oa_xpc_process_retain(oa_xpc_process *process,
                                    oa_xpc_process **out,
                                    int32_t *security_status);
void oa_xpc_process_free(oa_xpc_process *process);

/* why, when not NULL, receives the condition a refused server proof failed. */
oa_xpc_status oa_xpc_client_open(const char *service,
                                 const char *expected_program,
                                 uint32_t expected_euid,
                                 size_t max_reply,
                                 uint64_t deadline_ns,
                                 oa_xpc_cancel *cancel,
                                 oa_xpc_client **out,
                                 char *why, size_t why_len);
/* oa_xpc_client_open whose server must also meet publisher_requirement, a
   code requirement joined to the program's designated requirement. */
oa_xpc_status oa_xpc_client_open_requiring(const char *service,
                                           const char *expected_program,
                                           const char *publisher_requirement,
                                           uint32_t expected_euid,
                                           size_t max_reply,
                                           uint64_t deadline_ns,
                                           oa_xpc_cancel *cancel,
                                           oa_xpc_client **out,
                                           char *why, size_t why_len);
oa_xpc_status oa_xpc_client_call(oa_xpc_client *client,
                                 const void *request, size_t request_length,
                                 uint8_t one_way,
                                 uint64_t deadline_ns,
                                 oa_xpc_cancel *cancel,
                                 size_t *sent,
                                 void **reply, size_t *reply_length,
                                 uint8_t *proof_attribute,
                                 uint8_t *proof_required);
/* The bootstrap reply's capabilities, the framing words' bits; zero when the
   reply names none. */
uint64_t oa_xpc_client_capabilities(oa_xpc_client *client);
/* A request in parts on the client's session (IPC-S13), for a server whose
   capabilities carry capability_continued. Every message of the request
   carries "request", a token fresh per call (oa_xpc_request_token). A part
   {"generation","frame",part=true} is answered {"status":"continue"} once
   the handler has taken it, or with the call's own answer, which sets
   *answered and ends the request: the reply, a refusal ("too_large" is
   OA_XPC_TOO_LARGE) or "closed". The ending message is the ordinary call
   message. A part that fails, cancellation and the deadline included, closes
   the client: the handler takes nothing of the request. */
void oa_xpc_request_token(char token[17]);
oa_xpc_status oa_xpc_client_send_part(oa_xpc_client *client, const char *token,
                                      const void *part, size_t length,
                                      uint8_t one_way, uint64_t deadline_ns,
                                      oa_xpc_cancel *cancel, uint8_t *answered,
                                      void **reply, size_t *reply_length,
                                      uint8_t *proof_attribute,
                                      uint8_t *proof_required);
oa_xpc_status oa_xpc_client_end_parts(oa_xpc_client *client, const char *token,
                                      const void *last, size_t length,
                                      uint8_t one_way, uint64_t deadline_ns,
                                      oa_xpc_cancel *cancel, size_t *sent,
                                      void **reply, size_t *reply_length,
                                      uint8_t *proof_attribute,
                                      uint8_t *proof_required);
/* A request longer than part bytes in hand, sent as parts of part bytes with
   a fresh token; *sent counts the request bytes sent. */
oa_xpc_status oa_xpc_client_call_parts(oa_xpc_client *client,
                                       const void *request,
                                       size_t request_length, size_t part,
                                       uint8_t one_way,
                                       uint64_t deadline_ns,
                                       oa_xpc_cancel *cancel,
                                       size_t *sent,
                                       void **reply, size_t *reply_length,
                                       uint8_t *proof_attribute,
                                       uint8_t *proof_required);
/* The pid of the bootstrap reply's coherent sender connection (ID-M3). */
int32_t oa_xpc_client_server_pid(oa_xpc_client *client);
/* From now on, refuse a call reply whose coherent sender pid is not the
   bootstrap reply's (ID-M8). */
void oa_xpc_client_pin_server(oa_xpc_client *client);
void oa_xpc_client_close(oa_xpc_client *client);
void oa_xpc_client_free(oa_xpc_client *client);
void oa_xpc_bytes_free(void *bytes);

#ifdef __cplusplus
}
#endif
#endif
