#pragma once

#ifdef __cplusplus
extern "C" {
#endif

typedef struct sentinel_handle sentinel_handle_t;

sentinel_handle_t* sentinel_create(void);
void sentinel_destroy(sentinel_handle_t* handle);

/* Caller must free returned char* via sentinel_free_string(). */
char* sentinel_collect_snapshot_json(sentinel_handle_t* handle);
char* sentinel_detect_zombies_json(sentinel_handle_t* handle);

int sentinel_fim_add_watch(sentinel_handle_t* handle, const char* path);
int sentinel_fim_remove_watch(sentinel_handle_t* handle, const char* path);
char* sentinel_fim_poll_events_json(sentinel_handle_t* handle);
char* sentinel_fim_stat_hash_json(const char* path);

char* sentinel_run_syscall_demo_json(void);
char* sentinel_get_device_specs_json(void);

void sentinel_free_string(char* ptr);

#ifdef __cplusplus
}
#endif
