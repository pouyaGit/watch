The final offline check runner explicitly selects relevant unit regressions.
It does not claim that the complete deployment/integration suite passed.

An initial wider run included test_always_on, whose fixtures require the local
MongoDB socket and write only their dedicated zz-always-on records. The sandbox
refused the socket, and the run was interrupted rather than repeatedly waiting
for connection timeouts. That aborted run produced no target traffic or
successful fixture database writes. Relevant pure offline tests were selected
for the final run instead.

The browser reviewer also ran the existing test_oom_recovery module: eight
checks passed, while test_offset_wraps_using_filtered_count lacked a mock for
capacity._active_hosts and attempted a sandbox-denied local Mongo connection.
No unrelated test harness was changed. The existing HTTP client tests were
separately run successfully against their 127.0.0.1 fixture server.
