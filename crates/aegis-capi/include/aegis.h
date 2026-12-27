#pragma once

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Asks the engine for something by name, with its arguments as a JSON object. The names are in
 * crates/aegis-capi/src/lib.rs. It can be called from any thread, and it takes its time.
 *
 * @return {"ok": …} or {"error": "text to show"}, to be freed with aegis_free
 */
char *aegis_call(const char *method, const char *arguments);
void aegis_free(char *answer);

#ifdef __cplusplus
}
#endif
