ecm_add_test(reporttest.cpp TEST_NAME reporttest LINK_LIBRARIES aegis_ui_core Qt6::Test)
ecm_add_test(timelinetest.cpp TEST_NAME timelinetest LINK_LIBRARIES aegis_ui_core Qt6::Test)
ecm_add_test(vaultviewtest.cpp TEST_NAME vaultviewtest LINK_LIBRARIES aegis_ui_core Qt6::Test)
ecm_add_test(windowtest.cpp TEST_NAME windowtest LINK_LIBRARIES aegis_ui Qt6::Test)
set_tests_properties(reporttest timelinetest vaultviewtest windowtest PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen;LANGUAGE=en;QT_QUICK_CONTROLS_STYLE=org.kde.desktop")

find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_test(NAME translations COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/translations.py)
