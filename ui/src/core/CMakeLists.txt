add_library(aegis_ui_core STATIC engine.cpp report.cpp timeline.cpp vaultview.cpp)
target_include_directories(aegis_ui_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(aegis_ui_core PUBLIC Qt6::Core Qt6::Concurrent KF6::I18n PRIVATE engine)
