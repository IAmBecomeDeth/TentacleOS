// Copyright (c) 2025 HIGH CODE LLC
//
// TentacleOS is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// TentacleOS is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with TentacleOS. If not, see <https://www.gnu.org/licenses/>.

// Filesystem subsystem of the app ABI (api->fs): read access to /sdcard
// (TOS_CAP_FS_READ) and bounded atomic write/remove strictly under
// /sdcard/apps_data/ (TOS_CAP_FS_WRITE, ABI 1.29+).

#include "tos_api.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "esp_log.h"

#include "tos_app_ctx.h"

#ifndef TOS_FS_SD_ROOT
#define TOS_FS_SD_ROOT "/sdcard"
#endif
#define TOS_FS_APPS_DATA_ROOT  TOS_FS_SD_ROOT "/apps_data"
#define TOS_FS_PATH_MAX        256U
#define TOS_FS_WRITE_MAX_BYTES (64U * 1024U)
#define TOS_FS_TMP_SUFFIX      ".tmp"
#define TOS_FS_DIR_MODE        0755
#define TOS_FS_FILE_MODE       0644

static const char *TAG = "TOS_API_FS";

// Path must be absolute under /sdcard, with no ".." traversal.
static bool ok_path(const char *p) {
  size_t root_len = strlen(TOS_FS_SD_ROOT);
  if (p == NULL || strncmp(p, TOS_FS_SD_ROOT, root_len) != 0)
    return false;
  if (p[root_len] != '\0' && p[root_len] != '/') // reject e.g. "/sdcardevil"
    return false;
  if (strstr(p, "..") != NULL)
    return false;
  return true;
}

static int fs_lstat(const char *path, struct stat *out_st) {
#if !defined(ESP_PLATFORM) && defined(S_ISLNK)
  return lstat(path, out_st);
#else
  return stat(path, out_st);
#endif
}

static esp_err_t check_write_gate(void) {
  if (tos_app_ctx_current() == NULL || !tos_app_cap_check(TOS_CAP_FS_WRITE)) {
    return ESP_ERR_NOT_SUPPORTED;
  }
  if (tos_api_get()->should_stop() != 0) {
    return ESP_ERR_INVALID_STATE;
  }
  return ESP_OK;
}

static esp_err_t normalize_apps_data_path(const char *path, char *out_path, size_t out_cap) {
  if (path == NULL || out_path == NULL || out_cap < TOS_FS_PATH_MAX) {
    return ESP_ERR_INVALID_ARG;
  }

  size_t root_len = strlen(TOS_FS_APPS_DATA_ROOT);
  if (strncmp(path, TOS_FS_APPS_DATA_ROOT, root_len) != 0 || path[root_len] != '/') {
    return ESP_ERR_INVALID_ARG;
  }

  const char *rel = path + root_len + 1;
  size_t path_len = strlen(path);
  if (*rel == '\0' || path_len >= out_cap - sizeof(TOS_FS_TMP_SUFFIX)) {
    return ESP_ERR_INVALID_ARG;
  }

#ifdef S_ISLNK
  struct stat root_st;
  if (fs_lstat(TOS_FS_SD_ROOT, &root_st) == 0 && S_ISLNK(root_st.st_mode)) {
    return ESP_ERR_INVALID_ARG;
  }
  if (fs_lstat(TOS_FS_APPS_DATA_ROOT, &root_st) == 0 && S_ISLNK(root_st.st_mode)) {
    return ESP_ERR_INVALID_ARG;
  }
#endif

  size_t pos = root_len;
  memcpy(out_path, TOS_FS_APPS_DATA_ROOT, root_len);
  out_path[pos] = '\0';

  const char *cur = rel;
  while (*cur != '\0') {
    const char *slash = strchr(cur, '/');
    size_t seg_len = (slash != NULL) ? (size_t)(slash - cur) : strlen(cur);
    if (seg_len == 0) {
      return ESP_ERR_INVALID_ARG;
    }
    if ((seg_len == 1 && cur[0] == '.') || (seg_len == 2 && cur[0] == '.' && cur[1] == '.')) {
      return ESP_ERR_INVALID_ARG;
    }
    if (memchr(cur, '\\', seg_len) != NULL) {
      return ESP_ERR_INVALID_ARG;
    }
    if (pos + 1 + seg_len + sizeof(TOS_FS_TMP_SUFFIX) > out_cap) {
      return ESP_ERR_INVALID_ARG;
    }

    out_path[pos++] = '/';
    memcpy(out_path + pos, cur, seg_len);
    pos += seg_len;
    out_path[pos] = '\0';

#ifdef S_ISLNK
    struct stat seg_st;
    if (fs_lstat(out_path, &seg_st) == 0 && S_ISLNK(seg_st.st_mode)) {
      return ESP_ERR_INVALID_ARG;
    }
#endif

    if (slash == NULL) {
      break;
    }
    cur = slash + 1;
    if (*cur == '\0') {
      return ESP_ERR_INVALID_ARG;
    }
  }

  return ESP_OK;
}

static esp_err_t ensure_dir(const char *dir) {
  struct stat st;
  if (fs_lstat(dir, &st) == 0) {
#ifdef S_ISLNK
    if (S_ISLNK(st.st_mode)) {
      return ESP_ERR_INVALID_ARG;
    }
#endif
    return S_ISDIR(st.st_mode) ? ESP_OK : ESP_ERR_INVALID_ARG;
  }
  if (errno != ENOENT) {
    return ESP_FAIL;
  }
  if (mkdir(dir, TOS_FS_DIR_MODE) != 0) {
    if (errno == EEXIST) {
      if (fs_lstat(dir, &st) == 0 && S_ISDIR(st.st_mode)) {
#ifdef S_ISLNK
        if (S_ISLNK(st.st_mode)) {
          return ESP_ERR_INVALID_ARG;
        }
#endif
        return ESP_OK;
      }
      return ESP_ERR_INVALID_ARG;
    }
    ESP_LOGE(TAG, "mkdir %s failed: %s", dir, strerror(errno));
    return ESP_FAIL;
  }
  return ESP_OK;
}

static esp_err_t ensure_parent_dirs(const char *norm_path) {
  esp_err_t ret = ensure_dir(TOS_FS_APPS_DATA_ROOT);
  if (ret != ESP_OK) {
    return ret;
  }

  char dir_buf[TOS_FS_PATH_MAX];
  size_t norm_len = strlen(norm_path);
  if (norm_len >= sizeof(dir_buf)) {
    return ESP_ERR_INVALID_ARG;
  }
  memcpy(dir_buf, norm_path, norm_len + 1);

  size_t root_len = strlen(TOS_FS_APPS_DATA_ROOT);
  for (size_t i = root_len + 1; i < norm_len; i++) {
    if (dir_buf[i] == '/') {
      dir_buf[i] = '\0';
      ret = ensure_dir(dir_buf);
      if (ret != ESP_OK) {
        return ret;
      }
      dir_buf[i] = '/';
    }
  }
  return ESP_OK;
}

static int fs_list(const char *path, tos_fs_dirent_t *out, int max) {
  if (!tos_app_cap_check(TOS_CAP_FS_READ) || !ok_path(path) || out == NULL || max <= 0)
    return -1;
  DIR *d = opendir(path);
  if (d == NULL)
    return -1;
  int n = 0;
  struct dirent *e;
  while ((e = readdir(d)) != NULL && n < max) {
    if (e->d_name[0] == '.') // skip ".", "..", hidden
      continue;
    tos_fs_dirent_t *o = &out[n];
    memset(o, 0, sizeof(*o));
    strlcpy(o->name, e->d_name, sizeof(o->name));
    char full[300];
    snprintf(full, sizeof(full), "%s/%s", path, e->d_name);
    struct stat st;
    if (stat(full, &st) == 0) {
      o->is_dir = S_ISDIR(st.st_mode);
      o->size = (uint32_t)st.st_size;
    } else {
      o->is_dir = (e->d_type == DT_DIR);
    }
    n++;
  }
  closedir(d);
  return n;
}

static long fs_size(const char *path) {
  if (!tos_app_cap_check(TOS_CAP_FS_READ) || !ok_path(path))
    return -1;
  struct stat st;
  if (stat(path, &st) != 0)
    return -1;
  return (long)st.st_size;
}

static void *fs_open(const char *path) {
  if (!tos_app_cap_check(TOS_CAP_FS_READ) || !ok_path(path))
    return NULL;
  return (void *)fopen(path, "rb");
}

static int fs_read(void *handle, void *buf, int len) {
  if (!tos_app_cap_check(TOS_CAP_FS_READ) || handle == NULL || buf == NULL || len <= 0)
    return -1;
  return (int)fread(buf, 1, (size_t)len, (FILE *)handle);
}

static int fs_seek(void *handle, long offset) {
  if (!tos_app_cap_check(TOS_CAP_FS_READ) || handle == NULL || offset < 0)
    return -1;
  return fseek((FILE *)handle, offset, SEEK_SET) == 0 ? 0 : -1;
}

static void fs_close(void *handle) {
  if (handle != NULL)
    fclose((FILE *)handle);
}

static esp_err_t fs_write_file(const char *path, const void *buf, size_t len) {
  esp_err_t ret = check_write_gate();
  if (ret != ESP_OK) {
    return ret;
  }
  if (path == NULL || (buf == NULL && len > 0)) {
    return ESP_ERR_INVALID_ARG;
  }
  if (len > TOS_FS_WRITE_MAX_BYTES) {
    return ESP_ERR_INVALID_SIZE;
  }

  char norm[TOS_FS_PATH_MAX];
  ret = normalize_apps_data_path(path, norm, sizeof(norm));
  if (ret != ESP_OK) {
    return ret;
  }

  struct stat st;
  if (stat(norm, &st) == 0 && S_ISDIR(st.st_mode)) {
    return ESP_ERR_INVALID_ARG;
  }

  ret = ensure_parent_dirs(norm);
  if (ret != ESP_OK) {
    return ret;
  }

  char tmp[TOS_FS_PATH_MAX];
  int tmp_len = snprintf(tmp, sizeof(tmp), "%s%s", norm, TOS_FS_TMP_SUFFIX);
  if (tmp_len <= 0 || (size_t)tmp_len >= sizeof(tmp)) {
    return ESP_ERR_INVALID_ARG;
  }

#ifdef S_ISLNK
  if (fs_lstat(tmp, &st) == 0 && S_ISLNK(st.st_mode)) {
    return ESP_ERR_INVALID_ARG;
  }
#endif

  int fd = -1;
  FILE *f = NULL;
  bool has_tmp = false;

  int flags = O_WRONLY | O_CREAT | O_TRUNC;
#ifdef O_NOFOLLOW
  flags |= O_NOFOLLOW;
#endif
  fd = open(tmp, flags, TOS_FS_FILE_MODE);
  if (fd < 0) {
    ESP_LOGE(TAG, "open %s failed: %s", tmp, strerror(errno));
#ifdef ELOOP
    ret = (errno == ELOOP) ? ESP_ERR_INVALID_ARG : ESP_FAIL;
#else
    ret = ESP_FAIL;
#endif
    goto cleanup;
  }
  has_tmp = true;

  f = fdopen(fd, "wb");
  if (f == NULL) {
    ESP_LOGE(TAG, "fdopen %s failed: %s", tmp, strerror(errno));
    ret = ESP_FAIL;
    goto cleanup;
  }
  fd = -1;

  bool is_ok = (len == 0) || (fwrite(buf, 1, len, f) == len);
  if (is_ok) {
    is_ok = (fflush(f) == 0);
  }
  int close_ret = fclose(f);
  f = NULL;
  if (!is_ok || close_ret != 0) {
    ESP_LOGE(TAG, "write %s failed: %s", tmp, strerror(errno));
    ret = ESP_FAIL;
    goto cleanup;
  }

  if (rename(tmp, norm) == 0) {
    has_tmp = false;
    ret = ESP_OK;
    goto cleanup;
  }

  if (errno == EEXIST) {
    if (remove(norm) != 0) {
      ESP_LOGE(TAG, "remove %s failed: %s", norm, strerror(errno));
      ret = ESP_FAIL;
      goto cleanup;
    }
    if (rename(tmp, norm) == 0) {
      has_tmp = false;
      ret = ESP_OK;
      goto cleanup;
    }
  }

  ESP_LOGE(TAG, "rename %s -> %s failed: %s", tmp, norm, strerror(errno));
  ret = ESP_FAIL;

cleanup:
  if (f != NULL) {
    fclose(f);
  } else if (fd >= 0) {
    close(fd);
  }
  if (has_tmp) {
    (void)remove(tmp);
  }
  return ret;
}

static esp_err_t fs_remove_file(const char *path) {
  esp_err_t ret = check_write_gate();
  if (ret != ESP_OK) {
    return ret;
  }
  if (path == NULL) {
    return ESP_ERR_INVALID_ARG;
  }

  char norm[TOS_FS_PATH_MAX];
  ret = normalize_apps_data_path(path, norm, sizeof(norm));
  if (ret != ESP_OK) {
    return ret;
  }

  struct stat st;
  if (fs_lstat(norm, &st) != 0) {
    if (errno == ENOENT) {
      return ESP_ERR_NOT_FOUND;
    }
    return ESP_FAIL;
  }
#ifdef S_ISLNK
  if (S_ISLNK(st.st_mode)) {
    return ESP_ERR_INVALID_ARG;
  }
#endif
  if (S_ISDIR(st.st_mode)) {
    return ESP_ERR_INVALID_ARG;
  }

  if (unlink(norm) != 0) {
    if (errno == ENOENT) {
      return ESP_ERR_NOT_FOUND;
    }
    ESP_LOGE(TAG, "unlink %s failed: %s", norm, strerror(errno));
    return ESP_FAIL;
  }
  return ESP_OK;
}

const tos_fs_api_t tos_fs_api_impl = {
    .list = fs_list,
    .size = fs_size,
    .open = fs_open,
    .read = fs_read,
    .seek = fs_seek,
    .close = fs_close,
    .write_file = fs_write_file,
    .remove_file = fs_remove_file,
};
