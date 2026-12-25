cmake_minimum_required(VERSION 3.21)
project(sweep VERSION 1.1.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

option(SWEEP_BUILD_TESTS "Build Sweep offscreen test suite" ON)
option(SWEEP_ENABLE_LTO "Enable link-time optimization in Release builds" ON)

set(sweep_qt_components Core Gui Network PrintSupport Qml Quick QuickControls2 DBus)
if(SWEEP_BUILD_TESTS)
  list(APPEND sweep_qt_components Test)
endif()
find_package(Qt6 REQUIRED COMPONENTS ${sweep_qt_components})

# Everything but main.cpp, shared by the app and the tests, so each source
# compiles once and a new file in src/ needs no line here.
file(GLOB sweep_sources CONFIGURE_DEPENDS src/*.cpp src/*.h)
list(REMOVE_ITEM sweep_sources ${CMAKE_SOURCE_DIR}/src/main.cpp)
add_library(sweep_core STATIC ${sweep_sources})
target_include_directories(sweep_core PUBLIC src)
target_link_libraries(sweep_core PUBLIC
  Qt6::Core Qt6::Gui Qt6::Network Qt6::PrintSupport Qt6::Qml Qt6::Quick Qt6::QuickControls2 Qt6::DBus)
target_compile_options(sweep_core PUBLIC -Wall -Wextra
  $<$<CONFIG:Release>:-ffunction-sections -fdata-sections -fvisibility=hidden -fvisibility-inlines-hidden>)

add_executable(sweep src/main.cpp src/resources.qrc)
target_link_libraries(sweep PRIVATE sweep_core)
target_link_options(sweep PRIVATE
  $<$<CONFIG:Release>:-Wl,--gc-sections -Wl,--as-needed>)

if(SWEEP_ENABLE_LTO AND CMAKE_BUILD_TYPE STREQUAL "Release")
  include(CheckIPOSupported)
  check_ipo_supported(RESULT sweep_ipo_supported OUTPUT sweep_ipo_error)
  if(sweep_ipo_supported)
    set_property(TARGET sweep_core sweep PROPERTY INTERPROCEDURAL_OPTIMIZATION TRUE)
  endif()
endif()

# The tests load the real Main.qml, so they carry the resources too.
if(SWEEP_BUILD_TESTS)
  enable_testing()
  add_executable(sweep_tests tests/sweep_tests.cpp src/resources.qrc)
  target_link_libraries(sweep_tests PRIVATE sweep_core Qt6::Test)
  add_test(NAME sweep_tests COMMAND sweep_tests)
  set_tests_properties(sweep_tests PROPERTIES ENVIRONMENT QT_QPA_PLATFORM=offscreen)
endif()

# `cmake --install build --prefix ~/.local` puts the app in the launcher
# before it is packaged; a package installs the same files under /usr.
include(GNUInstallDirs)
install(TARGETS sweep RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES share/sweep.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
install(FILES share/sweep.svg DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps)
install(FILES LICENSE DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/sweep)
