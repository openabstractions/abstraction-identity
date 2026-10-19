//go:build darwin && cgo

#include "process_instance_native.h"
#include <mach/mach.h>
#include <bsm/libbsm.h>
#include <unistd.h>

int32_t oa_process_generation(int32_t pid, uint32_t *generation) {
  if (!generation || pid <= 0) return KERN_INVALID_ARGUMENT;
  *generation = 0;
  int own = pid == getpid();
  mach_port_t task = mach_task_self();
  if (!own) {
    kern_return_t k = task_name_for_pid(mach_task_self(), pid, &task);
    if (k != KERN_SUCCESS) return k;
  }
  audit_token_t token = {0};
  mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
  kern_return_t k = task_info(task, TASK_AUDIT_TOKEN, (task_info_t)&token, &count);
  if (!own) mach_port_deallocate(mach_task_self(), task);
  if (k != KERN_SUCCESS) return k;
  if (count != TASK_AUDIT_TOKEN_COUNT || audit_token_to_pid(token) != pid) return KERN_FAILURE;
  *generation = (uint32_t)audit_token_to_pidversion(token);
  return *generation ? KERN_SUCCESS : KERN_FAILURE;
}
