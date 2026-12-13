cmake_minimum_required(VERSION 3.21)
project(omalanscan VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(Qt6 REQUIRED COMPONENTS Core Gui Network PrintSupport Qml Quick QuickControls2 DBus Test)

# Everything but main.cpp, shared by the app and the tests, so each source
# compiles once and a new file in src/ needs no line here.
file(GLOB omalanscan_sources CONFIGURE_DEPENDS src/*.cpp src/*.h)
list(REMOVE_ITEM omalanscan_sources ${CMAKE_SOURCE_DIR}/src/main.cpp)
add_library(omalanscan_core STATIC ${omalanscan_sources})
target_include_directories(omalanscan_core PUBLIC src)
target_link_libraries(omalanscan_core PUBLIC
  Qt6::Core Qt6::Gui Qt6::Network Qt6::PrintSupport Qt6::Qml Qt6::Quick Qt6::QuickControls2 Qt6::DBus)
target_compile_options(omalanscan_core PUBLIC -Wall -Wextra
  $<$<CONFIG:Release>:-ffunction-sections -fdata-sections>)

add_executable(omalanscan src/main.cpp src/resources.qrc)
target_link_libraries(omalanscan PRIVATE omalanscan_core)
target_link_options(omalanscan PRIVATE
  $<$<CONFIG:Release>:-Wl,--gc-sections -s>)

# The tests load the real Main.qml, so they carry the resources too.
enable_testing()
add_executable(omalanscan_tests tests/omalanscan_tests.cpp src/resources.qrc)
target_link_libraries(omalanscan_tests PRIVATE omalanscan_core Qt6::Test)
add_test(NAME omalanscan_tests COMMAND omalanscan_tests)
set_tests_properties(omalanscan_tests PROPERTIES ENVIRONMENT QT_QPA_PLATFORM=offscreen)

# `cmake --install build --prefix ~/.local` puts the app in the launcher
# before it is packaged; a package installs the same files under /usr.
include(GNUInstallDirs)
install(TARGETS omalanscan RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES share/omalanscan.desktop DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
install(FILES share/omalanscan.svg DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps)
install(FILES LICENSE DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/omalanscan)
