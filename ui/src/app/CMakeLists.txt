# Everything but main(), so that the tests can use it too.
qt_add_library(aegis_ui STATIC activity.cpp application.cpp noticelistener.cpp security.cpp source.cpp vaults.cpp)
file(GLOB icons RELATIVE ${CMAKE_CURRENT_SOURCE_DIR} CONFIGURE_DEPENDS icons/*.svg)
file(GLOB pages RELATIVE ${CMAKE_CURRENT_SOURCE_DIR} CONFIGURE_DEPENDS qml/*.qml)
foreach(page ${pages})
    get_filename_component(name ${page} NAME)
    set_source_files_properties(${page} PROPERTIES QT_RESOURCE_ALIAS ${name})
endforeach()
set(shields)
foreach(shield merlon-security merlon-security-warning merlon-security-alert)
    set_source_files_properties(${PROJECT_SOURCE_DIR}/data/${shield}.svg PROPERTIES QT_RESOURCE_ALIAS ${shield}.svg)
    list(APPEND shields ${PROJECT_SOURCE_DIR}/data/${shield}.svg)
endforeach()
qt_add_qml_module(aegis_ui
    URI org.merlon.security.ui
    VERSION 1.0
    NO_PLUGIN
    QML_FILES ${pages}
    RESOURCES ${icons} ${shields}
)
target_include_directories(aegis_ui PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(aegis_ui PUBLIC
    aegis_ui_core
    Qt6::DBus Qt6::Gui Qt6::Qml Qt6::Quick Qt6::QuickControls2 Qt6::Widgets
    KF6::I18n KF6::I18nQml KF6::WindowSystem
)

add_executable(aegis-ui main.cpp)
target_link_libraries(aegis-ui PRIVATE aegis_ui KF6::CoreAddons KF6::Crash KF6::DBusAddons KF6::IconThemes)
install(TARGETS aegis-ui ${KDE_INSTALL_TARGETS_DEFAULT_ARGS})
# The licence of the icons asks for it to go with every copy.
install(FILES icons/LICENSE DESTINATION ${KDE_INSTALL_DATADIR}/licenses/aegis RENAME fluentui-system-icons.txt)
