# 正式程序独立于单元测试，保持可执行文件位于 build 根目录。
add_executable(filecrypt ../main.cpp ../platform/password.cpp)
target_sources(filecrypt PRIVATE
    cli.cpp
    progress.cpp
    options.cpp
    commands/crypt.cpp
    commands/verify.cpp
    commands/rekey.cpp
    commands/info.cpp
    commands/sample.cpp
    commands/password.cpp)
target_link_libraries(filecrypt PRIVATE FileCrypt::App)
if(WIN32)
    target_sources(filecrypt PRIVATE win32_access.cpp)
    target_link_libraries(filecrypt PRIVATE shell32 advapi32)
endif()
if(MINGW)
    target_link_options(filecrypt PRIVATE -municode)
endif()
set_target_properties(filecrypt PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
