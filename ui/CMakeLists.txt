cmake_minimum_required(VERSION 3.22)
project(aegis-ui VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(ECM 6.16 REQUIRED NO_MODULE)
list(APPEND CMAKE_MODULE_PATH ${ECM_MODULE_PATH})
include(KDEInstallDirs)
include(KDECMakeSettings)
include(KDECompilerSettings NO_POLICY_SCOPE)
include(ECMAddTests)
include(FeatureSummary)

find_package(Qt6 6.8 REQUIRED COMPONENTS Concurrent Core DBus Gui Qml Quick QuickControls2 Test Widgets)
find_package(KF6 6.18 REQUIRED COMPONENTS CoreAddons Crash DBusAddons I18n IconThemes Kirigami WindowSystem)
find_package(LayerShellQt 6.4 REQUIRED)
find_program(CARGO cargo REQUIRED)
qt_policy(SET QTP0001 NEW)
qt_policy(SET QTP0004 NEW)

add_definitions(-DTRANSLATION_DOMAIN="aegis-ui")
# The fields that are not named have their value in the struct.
add_compile_options(-Wno-missing-field-initializers)

# The engine. Cargo knows by itself whether there is something to build.
set(ENGINE ${PROJECT_SOURCE_DIR}/../crates/aegis-capi)
set(ENGINE_ICONS ${PROJECT_SOURCE_DIR}/../crates/aegis-core/icons)
set(ENGINE_LIBRARY ${PROJECT_SOURCE_DIR}/../target/release/libaegis_capi.a)
add_custom_target(engine_build
    COMMAND ${CARGO} build --release --locked --quiet -p aegis-capi
    WORKING_DIRECTORY ${ENGINE}
    BYPRODUCTS ${ENGINE_LIBRARY}
    USES_TERMINAL
)
add_library(engine STATIC IMPORTED)
set_target_properties(engine PROPERTIES
    IMPORTED_LOCATION ${ENGINE_LIBRARY}
    INTERFACE_INCLUDE_DIRECTORIES ${ENGINE}/include
)
add_dependencies(engine engine_build)

add_subdirectory(src/core)
add_subdirectory(src/app)
if(BUILD_TESTING)
    add_subdirectory(autotests)
endif()

# Makes the catalogs, in locale/. The files are put in place by the installer of crates/aegis-core.
ki18n_install(po)

feature_summary(WHAT ALL FATAL_ON_MISSING_REQUIRED_PACKAGES)
