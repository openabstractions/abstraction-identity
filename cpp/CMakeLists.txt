cmake_minimum_required(VERSION 3.16)
project(abstraction_ipc VERSION 0.9.0 LANGUAGES C CXX)
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
find_package(Threads REQUIRED)
# Local path identity has no IPC, runtime selection or AppModel dependency.
add_library(abstraction_fileid STATIC src/fileid_private.cpp)
add_library(abstraction::fileid ALIAS abstraction_fileid)
set_target_properties(abstraction_fileid PROPERTIES EXPORT_NAME fileid POSITION_INDEPENDENT_CODE ON)
target_compile_features(abstraction_fileid PUBLIC cxx_std_17)
target_include_directories(abstraction_fileid PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_link_libraries(abstraction_fileid PUBLIC Threads::Threads ${CMAKE_DL_LIBS})
install(TARGETS abstraction_fileid EXPORT abstraction_fileidTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
set(fileid_config_dir ${CMAKE_INSTALL_LIBDIR}/cmake/abstraction_fileid)
install(EXPORT abstraction_fileidTargets NAMESPACE abstraction:: DESTINATION ${fileid_config_dir})
configure_package_config_file(cmake/abstraction_fileidConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/abstraction_fileidConfig.cmake INSTALL_DESTINATION ${fileid_config_dir})
write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/abstraction_fileidConfigVersion.cmake
    COMPATIBILITY SameMajorVersion)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/abstraction_fileidConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/abstraction_fileidConfigVersion.cmake DESTINATION ${fileid_config_dir})
set(fileid_platform_libs "${CMAKE_THREAD_LIBS_INIT}")
foreach(library IN LISTS CMAKE_DL_LIBS)
    string(APPEND fileid_platform_libs " -l${library}")
endforeach()
configure_file(cmake/abstraction_fileid.pc.in abstraction_fileid.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/abstraction_fileid.pc
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
set(abstraction_ipc_sources src/client.cpp src/channel.cpp)
if(WIN32)
    # The runtime publisher check proves install-folder containment by native
    # folder identity. The objects join the library; their symbols stay inside.
    add_library(abstraction_ipc_fileid OBJECT src/fileid_private.cpp)
    set_target_properties(abstraction_ipc_fileid PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON
        POSITION_INDEPENDENT_CODE ON)
    target_include_directories(abstraction_ipc_fileid PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    list(APPEND abstraction_ipc_sources $<TARGET_OBJECTS:abstraction_ipc_fileid>)
endif()
if(APPLE)
    list(APPEND abstraction_ipc_sources ../xpc_native_darwin.c)
    set_source_files_properties(../xpc_native_darwin.c PROPERTIES COMPILE_OPTIONS "-fblocks")
endif()
add_library(abstraction_ipc ${abstraction_ipc_sources})
add_library(abstraction::ipc ALIAS abstraction_ipc)
# The static archive is linked into shared modules such as the Node addon, and
# Linux links a shared object only from position-independent code. The interface
# property is exported, so a consumer's target agrees with the archive.
set_target_properties(abstraction_ipc PROPERTIES EXPORT_NAME ipc)
# Platform link requirements come from link-dependencies.txt, the one list Rust
# build.rs also reads from the installed prefix. cxx-runtime entries are supplied
# by the C++ linker CMake consumers already use.
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/link-dependencies.txt" abstraction_ipc_link_lines REGEX "^[^#]")
function(configure_abstraction_ipc target)
    set_target_properties(${target} PROPERTIES
        POSITION_INDEPENDENT_CODE ON INTERFACE_POSITION_INDEPENDENT_CODE ON)
    target_compile_features(${target} PRIVATE cxx_std_17)
    foreach(line IN LISTS abstraction_ipc_link_lines)
        string(REGEX MATCHALL "[^ \t]+" fields "${line}")
        list(LENGTH fields field_count)
        if(NOT field_count EQUAL 3)
            message(FATAL_ERROR "link-dependencies.txt: expected '<platform> <kind> <library>': ${line}")
        endif()
        list(GET fields 0 link_platform)
        list(GET fields 1 link_kind)
        list(GET fields 2 link_name)
        if(link_platform STREQUAL "windows")
            set(link_platform_id Windows)
        elseif(link_platform STREQUAL "linux")
            set(link_platform_id Linux)
        elseif(link_platform STREQUAL "macos")
            set(link_platform_id Darwin)
        else()
            message(FATAL_ERROR "link-dependencies.txt: unknown platform ${link_platform}")
        endif()
        if(link_kind STREQUAL "system")
            target_link_libraries(${target} PUBLIC "$<$<PLATFORM_ID:${link_platform_id}>:${link_name}>")
        elseif(link_kind STREQUAL "framework" AND link_platform STREQUAL "macos")
            target_link_libraries(${target} PUBLIC "$<$<PLATFORM_ID:Darwin>:-framework ${link_name}>")
        elseif(NOT link_kind STREQUAL "cxx-runtime")
            message(FATAL_ERROR "link-dependencies.txt: unknown kind ${link_kind}")
        endif()
    endforeach()
    # The headers, and beside them the transport constants scripts/generate.targets
    # writes from identity.thrift (abstraction/ipc/constants/rec.h).
    target_include_directories(${target} PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
    target_compile_definitions(${target} PRIVATE ABSTRACTION_IPC_BUILD)
endfunction()
configure_abstraction_ipc(abstraction_ipc)
if(BUILD_SHARED_LIBS)
    target_compile_definitions(abstraction_ipc PUBLIC ABSTRACTION_IPC_SHARED)
else()
    # The current static archive contains both entry points in the same
    # object as the baseline call. Old installed targets lack this marker.
    target_compile_definitions(abstraction_ipc INTERFACE ABSTRACTION_IPC_DETAIL_LINK_TIMED)
endif()
option(ABSTRACTION_IPC_PORTABLE_WINDOWS "Link compiler runtimes into the Windows shared IPC library" OFF)
if(ABSTRACTION_IPC_PORTABLE_WINDOWS)
    if(NOT WIN32 OR NOT BUILD_SHARED_LIBS)
        message(FATAL_ERROR "ABSTRACTION_IPC_PORTABLE_WINDOWS requires a Windows shared build")
    elseif(MSVC)
        set_property(TARGET abstraction_ipc abstraction_ipc_fileid PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
        # The DLL is copied into the Python wheel and both optional OA apps.
        # A PE timestamp that changes on an identical rebuild would make the
        # reviewed app digest impossible to reproduce from pinned sources.
        target_link_options(abstraction_ipc PRIVATE "$<$<CONFIG:Release>:/Brepro>")
    elseif(MINGW)
        target_link_options(abstraction_ipc PRIVATE -static-libgcc -static-libstdc++ -static)
    else()
        message(FATAL_ERROR "ABSTRACTION_IPC_PORTABLE_WINDOWS has no rule for this Windows compiler")
    endif()
endif()
install(TARGETS abstraction_ipc EXPORT abstraction_ipcTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES abstraction/ipc/constants/rec.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/abstraction/ipc/constants)
install(FILES abstraction/ipc/framing/rec.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/abstraction/ipc/framing)
install(FILES link-dependencies.txt DESTINATION ${CMAKE_INSTALL_DATADIR}/abstraction_ipc)
set(config_dir ${CMAKE_INSTALL_LIBDIR}/cmake/abstraction_ipc)
install(EXPORT abstraction_ipcTargets NAMESPACE abstraction:: DESTINATION ${config_dir})
configure_package_config_file(cmake/abstraction_ipcConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/abstraction_ipcConfig.cmake INSTALL_DESTINATION ${config_dir})
write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/abstraction_ipcConfigVersion.cmake
    COMPATIBILITY SameMajorVersion)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/abstraction_ipcConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/abstraction_ipcConfigVersion.cmake DESTINATION ${config_dir})

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    option(ABSTRACTION_IPC_BUILD_TESTS "Build local C consumer tests" ON)
    if(ABSTRACTION_IPC_BUILD_TESTS)
        # Private migration conformance adapter, exercised by the existing Go
        # placetest factory through OA_FILEID_NATIVE_TEST. It is never installed.
        add_executable(fileid_conformance test/fileid_conformance.cpp)
        target_include_directories(fileid_conformance PRIVATE src)
        target_compile_features(fileid_conformance PRIVATE cxx_std_17)
        target_link_libraries(fileid_conformance PRIVATE abstraction::fileid)
        add_executable(fileid_read_policy test/fileid_read_policy.cpp)
        target_link_libraries(fileid_read_policy PRIVATE abstraction::fileid)
        # Recompile the same sources with private transport seams for this test.
        # The installed abstraction_ipc target stays independent of test options.
        add_library(abstraction_ipc_session_test STATIC ${abstraction_ipc_sources})
        configure_abstraction_ipc(abstraction_ipc_session_test)
        target_compile_definitions(abstraction_ipc_session_test PRIVATE ABSTRACTION_IPC_TEST_HOOKS)
        if(APPLE)
            # Invoked by the isolated launchd integration harness with its
            # temporary service name, trusted server program and uid.
            add_executable(ipc_xpc_client test/xpc/main.cpp)
            target_compile_features(ipc_xpc_client PRIVATE cxx_std_17)
            target_link_libraries(ipc_xpc_client PRIVATE abstraction::ipc)
            add_executable(ipc_xpc_listener_lifecycle test/xpc/listener_lifecycle.c)
            target_link_libraries(ipc_xpc_listener_lifecycle PRIVATE abstraction::ipc)
            # Compile the same native owner to check partial constructor states.
            add_executable(ipc_xpc_constructor_cleanup test/xpc/constructor_cleanup.c)
            target_compile_options(ipc_xpc_constructor_cleanup PRIVATE -fblocks)
            target_link_libraries(ipc_xpc_constructor_cleanup PRIVATE abstraction::ipc)
        endif()
        find_package(Threads REQUIRED)
        add_executable(ipc_c_consumer test/consumer/main.c test/consumer/fixture.cpp)
        target_compile_features(ipc_c_consumer PRIVATE cxx_std_17)
        target_link_libraries(ipc_c_consumer PRIVATE abstraction::ipc Threads::Threads)
        add_executable(ipc_cancellation_consumer test/cancellation/main.cpp test/consumer/fixture.cpp)
        target_compile_features(ipc_cancellation_consumer PRIVATE cxx_std_17)
        target_link_libraries(ipc_cancellation_consumer PRIVATE abstraction::ipc Threads::Threads)
        add_executable(ipc_server_trust test/server_trust/main.c test/server_trust/fixture.cpp)
        target_compile_features(ipc_server_trust PRIVATE cxx_std_17)
        target_link_libraries(ipc_server_trust PRIVATE abstraction::ipc Threads::Threads)
        enable_testing()
        add_test(NAME FileIDReadPolicy COMMAND fileid_read_policy)
        set_tests_properties(FileIDReadPolicy PROPERTIES SKIP_RETURN_CODE 77)
        add_subdirectory(test/fileid_probe)
        add_executable(ipc_current_principal test/current_principal/main.cpp)
        target_compile_features(ipc_current_principal PRIVATE cxx_std_17)
        target_link_libraries(ipc_current_principal PRIVATE abstraction::ipc)
        add_test(NAME CurrentPrincipal COMMAND ipc_current_principal)
        set_tests_properties(CurrentPrincipal PROPERTIES TIMEOUT 10)
        add_executable(ipc_runtime_selection test/runtime_selection/main.cpp)
        target_compile_features(ipc_runtime_selection PRIVATE cxx_std_17)
        target_link_libraries(ipc_runtime_selection PRIVATE abstraction::ipc Threads::Threads)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            add_executable(ipc_runtime_selection_legacy_uapi test/runtime_selection/main.cpp)
            target_compile_features(ipc_runtime_selection_legacy_uapi PRIVATE cxx_std_17)
            target_compile_definitions(ipc_runtime_selection_legacy_uapi PRIVATE ABSTRACTION_IPC_TEST_LEGACY_LINUX_UAPI)
            target_link_libraries(ipc_runtime_selection_legacy_uapi PRIVATE abstraction::ipc Threads::Threads)
            add_test(NAME RuntimeSelectionLegacyUAPI COMMAND ipc_runtime_selection_legacy_uapi)
            set_tests_properties(RuntimeSelectionLegacyUAPI PROPERTIES TIMEOUT 10)
            add_executable(ipc_runtime_selection_unavailable test/runtime_selection/unavailable.cpp)
            target_compile_features(ipc_runtime_selection_unavailable PRIVATE cxx_std_17)
            target_link_libraries(ipc_runtime_selection_unavailable PRIVATE abstraction::ipc Threads::Threads)
            target_link_options(ipc_runtime_selection_unavailable PRIVATE "-Wl,--wrap=syscall")
            add_test(NAME RuntimeSelectionUnavailable COMMAND ipc_runtime_selection_unavailable)
            set_tests_properties(RuntimeSelectionUnavailable PROPERTIES TIMEOUT 10)
        endif()
        add_executable(ipc_frame_errors test/errors/main.cpp)
        target_compile_features(ipc_frame_errors PRIVATE cxx_std_17)
        target_link_libraries(ipc_frame_errors PRIVATE abstraction::ipc)
        add_executable(ipc_session_client test/session/main.cpp)
        target_compile_features(ipc_session_client PRIVATE cxx_std_17)
        target_compile_definitions(ipc_session_client PRIVATE ABSTRACTION_IPC_TEST_HOOKS ABSTRACTION_IPC_DETAIL_LINK_TIMED)
        target_link_libraries(ipc_session_client PRIVATE abstraction_ipc_session_test Threads::Threads)
        add_executable(ipc_server_guard_order test/server_guard_order/main.cpp)
        target_compile_features(ipc_server_guard_order PRIVATE cxx_std_17)
        target_compile_definitions(ipc_server_guard_order PRIVATE ABSTRACTION_IPC_TEST_HOOKS NOMINMAX WIN32_LEAN_AND_MEAN)
        target_link_libraries(ipc_server_guard_order PRIVATE abstraction_ipc_session_test Threads::Threads)
        add_test(NAME ServerGuardOrder COMMAND ipc_server_guard_order)
        set_tests_properties(ServerGuardOrder PROPERTIES TIMEOUT 10)
        add_executable(ipc_runtime_signer test/runtime_signer/main.cpp)
        target_compile_features(ipc_runtime_signer PRIVATE cxx_std_17)
        target_compile_definitions(ipc_runtime_signer PRIVATE NOMINMAX)
        target_include_directories(ipc_runtime_signer PRIVATE include)
        target_link_libraries(ipc_runtime_signer PRIVATE abstraction::fileid)
        add_test(NAME RuntimeSigner COMMAND ipc_runtime_signer)
        set_tests_properties(RuntimeSigner PROPERTIES TIMEOUT 10)
        add_executable(ipc_creation_order test/creation_order/main.cpp)
        target_compile_features(ipc_creation_order PRIVATE cxx_std_17)
        target_link_libraries(ipc_creation_order PRIVATE abstraction::ipc)
        add_test(NAME CreationOrder COMMAND ipc_creation_order)
        set_tests_properties(CreationOrder PROPERTIES TIMEOUT 10)
        add_test(NAME FrameErrors COMMAND ipc_frame_errors)
        set_tests_properties(FrameErrors PROPERTIES TIMEOUT 10)
        add_test(NAME SessionClient COMMAND ipc_session_client)
        set_tests_properties(SessionClient PROPERTIES TIMEOUT 10)
        if(APPLE)
            add_test(NAME XPCListenerLifecycle COMMAND ipc_xpc_listener_lifecycle)
            set_tests_properties(XPCListenerLifecycle PROPERTIES TIMEOUT 10)
            add_test(NAME XPCConstructorCleanup COMMAND ipc_xpc_constructor_cleanup)
            set_tests_properties(XPCConstructorCleanup PROPERTIES TIMEOUT 10)
        endif()
        add_test(NAME RuntimeSelection COMMAND ipc_runtime_selection)
        set_tests_properties(RuntimeSelection PROPERTIES TIMEOUT 10)
        add_test(NAME ServerTrust COMMAND ipc_server_trust)
        set_tests_properties(ServerTrust PROPERTIES TIMEOUT 20)
        add_test(NAME CConsumer COMMAND ipc_c_consumer)
        set_tests_properties(CConsumer PROPERTIES TIMEOUT 10)
        add_test(NAME CancellationConsumer COMMAND ipc_cancellation_consumer)
        set_tests_properties(CancellationConsumer PROPERTIES TIMEOUT 20)
        # Installs this build's static package and links a shared module against
        # it, as the Node addon does. Unix only: Windows links DLLs from any object.
        if(UNIX AND NOT BUILD_SHARED_LIBS)
            add_test(NAME InstalledStaticSharedModule COMMAND ${CMAKE_COMMAND}
                -DBUILD_DIR=${CMAKE_BINARY_DIR}
                -DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/test/shared_module
                -DWORK_DIR=${CMAKE_BINARY_DIR}/shared-module-test
                -DCONFIG=$<CONFIG>
                -DC_COMPILER=${CMAKE_C_COMPILER}
                -DCXX_COMPILER=${CMAKE_CXX_COMPILER}
                -P ${CMAKE_CURRENT_SOURCE_DIR}/test/shared_module/run.cmake)
            set_tests_properties(InstalledStaticSharedModule PROPERTIES TIMEOUT 120)
        endif()
    endif()
endif()
