Fixed

- **Uring stays uring only while the completion session is on.** Turning
  the session off demotes that read to pread. Pread stays pread either way.
