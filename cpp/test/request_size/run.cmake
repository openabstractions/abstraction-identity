# Builds the Go fixture that serves both endpoints and runs the client under it.
execute_process(COMMAND ${GO} build -o ${FIXTURE} ./listen/testdata/requestsize
    WORKING_DIRECTORY ${MODULE_DIR} RESULT_VARIABLE built)
if(NOT built EQUAL 0)
    message(FATAL_ERROR "requestsize fixture did not build")
endif()
execute_process(COMMAND ${FIXTURE} ${CLIENT} RESULT_VARIABLE ran)
if(NOT ran EQUAL 0)
    message(FATAL_ERROR "request size client failed: ${ran}")
endif()
