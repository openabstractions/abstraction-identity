//go:build darwin && cgo

package xpcsplit

/*
#include <xpc/xpc.h>
#include <dispatch/dispatch.h>
#include <stdlib.h>
#include <string.h>

static void oa_split_answer_session(xpc_connection_t peer, const char *generation) {
  xpc_connection_set_event_handler(peer, ^(xpc_object_t m) {
    if (xpc_get_type(m) != XPC_TYPE_DICTIONARY) return;
    xpc_object_t r = xpc_dictionary_create_reply(m);
    if (!r) return;
    xpc_dictionary_set_string(r, "status", "ok");
    xpc_dictionary_set_string(r, "generation", generation);
    size_t n = 0;
    const void *frame = xpc_dictionary_get_data(m, "frame", &n);
    if (!xpc_dictionary_get_bool(m, "one_way"))
      xpc_dictionary_set_data(r, "frame", frame ? frame : "", frame ? n : 0);
    xpc_connection_send_message(peer, r);
    xpc_release(r);
  });
  xpc_connection_activate(peer);
}

// The session process: an anonymous listener that answers calls, and a Mach
// service that hands out that listener's endpoint.
static int oa_split_session(const char *service, const char *gen) {
  char *generation = strdup(gen);
  dispatch_queue_t q = dispatch_queue_create("org.openabstractions.test.split.session", NULL);
  xpc_connection_t anonymous = xpc_connection_create(NULL, q);
  if (!generation || !anonymous) return 1;
  xpc_connection_set_event_handler(anonymous, ^(xpc_object_t e) {
    if (xpc_get_type(e) == XPC_TYPE_CONNECTION) oa_split_answer_session((xpc_connection_t)e, generation);
  });
  xpc_connection_activate(anonymous);
  xpc_endpoint_t endpoint = xpc_endpoint_create(anonymous);
  xpc_connection_t l = xpc_connection_create_mach_service(service, q, XPC_CONNECTION_MACH_SERVICE_LISTENER);
  if (!endpoint || !l) return 1;
  xpc_connection_set_event_handler(l, ^(xpc_object_t e) {
    if (xpc_get_type(e) != XPC_TYPE_CONNECTION) return;
    xpc_connection_t peer = (xpc_connection_t)e;
    xpc_connection_set_event_handler(peer, ^(xpc_object_t m) {
      if (xpc_get_type(m) != XPC_TYPE_DICTIONARY) return;
      xpc_object_t r = xpc_dictionary_create_reply(m);
      if (!r) return;
      xpc_dictionary_set_value(r, "endpoint", endpoint);
      xpc_connection_send_message(peer, r);
      xpc_release(r);
    });
    xpc_connection_activate(peer);
  });
  xpc_connection_activate(l);
  return 0;
}

// The front process: it answers the content-free bootstrap with the session
// process's endpoint.
static int oa_split_front(const char *service, const char *session_service, const char *gen) {
  char *generation = strdup(gen);
  dispatch_queue_t q = dispatch_queue_create("org.openabstractions.test.split.front", NULL);
  xpc_connection_t session = xpc_connection_create_mach_service(session_service, q, 0);
  if (!generation || !session) return 1;
  xpc_connection_set_event_handler(session, ^(xpc_object_t e) { (void)e; });
  xpc_connection_activate(session);
  xpc_object_t ask = xpc_dictionary_create(NULL, NULL, 0);
  xpc_dictionary_set_string(ask, "kind", "endpoint");
  xpc_object_t answer = xpc_connection_send_message_with_reply_sync(session, ask);
  xpc_release(ask);
  xpc_object_t endpoint = answer && xpc_get_type(answer) == XPC_TYPE_DICTIONARY ? xpc_dictionary_get_value(answer, "endpoint") : NULL;
  if (!endpoint || xpc_get_type(endpoint) != XPC_TYPE_ENDPOINT) return 2;
  xpc_retain(endpoint);
  xpc_connection_t l = xpc_connection_create_mach_service(service, q, XPC_CONNECTION_MACH_SERVICE_LISTENER);
  if (!l) return 1;
  xpc_connection_set_event_handler(l, ^(xpc_object_t e) {
    if (xpc_get_type(e) != XPC_TYPE_CONNECTION) return;
    xpc_connection_t peer = (xpc_connection_t)e;
    xpc_connection_set_event_handler(peer, ^(xpc_object_t m) {
      if (xpc_get_type(m) != XPC_TYPE_DICTIONARY) return;
      xpc_object_t r = xpc_dictionary_create_reply(m);
      if (!r) return;
      const char *challenge = xpc_dictionary_get_string(m, "challenge");
      xpc_dictionary_set_string(r, "status", "ok");
      xpc_dictionary_set_string(r, "challenge", challenge ? challenge : "");
      xpc_dictionary_set_string(r, "generation", generation);
      xpc_dictionary_set_value(r, "endpoint", endpoint);
      xpc_connection_send_message(peer, r);
      xpc_release(r);
    });
    xpc_connection_activate(peer);
  });
  xpc_connection_activate(l);
  return 0;
}
*/
import "C"

import (
	"fmt"
	"unsafe"
)

const generation = "split-fixture"

// ServeSession answers calls on an anonymous listener and hands its endpoint
// to whoever asks on service. It returns once both are listening.
func ServeSession(service string) error {
	s, g := C.CString(service), C.CString(generation)
	defer C.free(unsafe.Pointer(s))
	defer C.free(unsafe.Pointer(g))
	if status := C.oa_split_session(s, g); status != 0 {
		return fmt.Errorf("xpcsplit: session status %d", int(status))
	}
	return nil
}

// ServeFront answers bootstraps on service with the endpoint it reads from
// sessionService. It returns once it is listening.
func ServeFront(service, sessionService string) error {
	s, ss, g := C.CString(service), C.CString(sessionService), C.CString(generation)
	defer C.free(unsafe.Pointer(s))
	defer C.free(unsafe.Pointer(ss))
	defer C.free(unsafe.Pointer(g))
	if status := C.oa_split_front(s, ss, g); status != 0 {
		return fmt.Errorf("xpcsplit: front status %d", int(status))
	}
	return nil
}
