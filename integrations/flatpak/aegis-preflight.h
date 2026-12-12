#pragma once
#include <gio/gio.h>
#include <unistd.h>

/* Called in the host process before Flatpak creates or migrates app data. */
static gboolean
aegis_prepare (const char *id, GError **error)
{
  const char *home = g_get_home_dir ();
  g_autofree char *name = g_strdup_printf ("flatpak-%s.enc", id);
  g_autofree char *path = g_build_filename (home, ".local/share/plasma-vault", name, NULL);
  g_autoptr(GFile) device = g_file_new_for_path (path);
  g_autoptr(GError) local = NULL;
  g_autoptr(GFileInfo) info = g_file_query_info (device, G_FILE_ATTRIBUTE_STANDARD_TYPE,
                                                 G_FILE_QUERY_INFO_NOFOLLOW_SYMLINKS,
                                                 NULL, &local);
  if (!info)
    {
      if (g_error_matches (local, G_IO_ERROR, G_IO_ERROR_NOT_FOUND))
        return TRUE;
      g_propagate_error (error, g_steal_pointer (&local));
      return FALSE;
    }

  if (geteuid () == 0 || geteuid () != getuid () || getegid () != getgid () ||
      !g_path_is_absolute (home) || g_file_info_get_file_type (info) != G_FILE_TYPE_DIRECTORY)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                           "Cannot prepare Aegis vault in this context");
      return FALSE;
    }

  g_autofree char *ctl = g_build_filename (home, ".local/bin/aegisctl", NULL);
  g_autoptr(GSubprocessLauncher) launcher = g_subprocess_launcher_new (G_SUBPROCESS_FLAGS_NONE);
  g_subprocess_launcher_setenv (launcher, "PATH", "/usr/bin:/bin", TRUE);
  g_autoptr(GSubprocess) child = g_subprocess_launcher_spawn (launcher, error, ctl,
                                                             "vault", "prepare-flatpak", id, NULL);
  return child && g_subprocess_wait_check (child, NULL, error);
}
