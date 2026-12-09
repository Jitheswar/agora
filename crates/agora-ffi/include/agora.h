/* Agora client C ABI. JSON in, JSON out. See docs/MOBILE.md for the operations. */
#ifndef AGORA_H
#define AGORA_H
#ifdef __cplusplus
extern "C" {
#endif

typedef struct AgoraSession AgoraSession;

/* config_json: {"store":"/path/agora.store","network":"tor"|"managed"|"loopback","socks":"127.0.0.1:9050","tor_bin":"tor"}
 * Returns NULL on error and sets *err (free with agora_string_free) when err is not NULL. */
AgoraSession *agora_session_new(const char *config_json, char **err);

/* request_json: {"op":"status"} etc. Returns {"ok":...} or {"error":"..."}; free with agora_string_free.
 * Blocks: call from a background thread. */
char *agora_call(AgoraSession *session, const char *request_json);

void agora_string_free(char *s);

/* Locks (saves) and frees the session. */
void agora_session_free(AgoraSession *session);

#ifdef __cplusplus
}
#endif
#endif
