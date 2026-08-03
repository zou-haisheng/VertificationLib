cmake_minimum_required(VERSION 3.15)

# 如果支持，请为 MSVC 编译器启用热重载。
if (POLICY CMP0141)
  cmake_policy(SET CMP0141 NEW)
  set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT "$<IF:$<AND:$<C_COMPILER_ID:MSVC>,$<CXX_COMPILER_ID:MSVC>>,$<$<CONFIG:Debug,RelWithDebInfo>:EditAndContinue>,$<$<CONFIG:Debug,RelWithDebInfo>:ProgramDatabase>>")
endif()

project(VertificationLib LANGUAGES CXX)

find_package(nlohmann_json CONFIG REQUIRED)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ==========================================
# 1. 全局配置运行时库为静态链接 (/MT)
# ==========================================
if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()


# ==========================================
# 3. 定义静态库目标与源文件
# ==========================================
add_library(Vertification STATIC
    VertificationLib.h
    VertificationLib.cpp
)

# ==========================================
# 4. 链接 Windows 系统库 (改为 PUBLIC)
# ==========================================
if(WIN32)
    # 改为 PUBLIC 链接！这样后面的测试程序 VertificationTest 
    # 链接了 Vertification 后，会自动继承这些 Windows 底层库，绝不报错
    target_link_libraries(Vertification PUBLIC 
        nlohmann_json::nlohmann_json  # JSON 库
        wbemuuid
        ole32        # 建议带上，WMI 底层依赖 COM
        oleaut32     # 建议带上，WMI 传递字符串数据依赖它
    )
endif()

# ==========================================
# 5. 添加测试用的控制台程序
# ==========================================
add_executable(VertificationTest main.cpp)
# 测试程序链接 OpenSSL 以及你的硬件库
target_link_libraries(VertificationTest PRIVATE 
    Vertification  # 此时它会自动继承上面的 wbemuuid/ole32 等系统库
)
