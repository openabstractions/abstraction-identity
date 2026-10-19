#ifndef OA_PROCESS_INSTANCE_NATIVE_H
#define OA_PROCESS_INSTANCE_NATIVE_H
#include <stdint.h>
/* oa_process_generation reads pid's pidversion from its task's kernel audit
   token: this task's own token for getpid(), and a task name right from
   task_name_for_pid for any other pid [ID-M8]. It returns 0 and sets
   *generation when the token names pid. Any other result is the failing
   kern_return_t, or KERN_FAILURE when the token names another pid. */
int32_t oa_process_generation(int32_t pid, uint32_t *generation);
#endif
