# Integration tests

## Running the integration tests with meson + mkosi

To run the integration tests with meson + mkosi, make sure you're running the
latest version of mkosi. See
[`docs/HACKING.md`](https://github.com/systemd/systemd/blob/main/docs/HACKING.md)
for more specific details. Make sure `mkosi` is available in `$PATH` when
reconfiguring meson to make sure it is picked up properly.

If you haven't done it already, be sure to generate signing keys for `mkosi`:

```shell
$ mkosi genkey
```

Next, we can build the integration test image with meson:

```shell
$ mkosi -f box -- meson compile -C build mkosi
```

By default, the `mkosi` meson target which builds the integration test image depends on
other meson targets to build various systemd tools that are used to build the image to make
sure they are up-to-date. If you instead want the already installed systemd tools on the
host to be used, you can run `mkosi` manually to build the image. To build the integration test
image without meson, run the following:

```shell
$ mkosi -f
```

Note that by default we assume that `build/` is used as the meson build directory that will be used to run
the integration tests. If you want to use another directory as the meson build directory, you will have to
configure the mkosi build directory (`BuildDirectory=`), cache directory (`CacheDirectory=`) and output
directory (`OutputDirectory=`) to point to the other directory using `mkosi/mkosi.local.conf`.

After the image has been built, the integration tests can be run with:

```shell
$ mkosi -f box -- meson test -C build --setup=integration --suite integration-tests --num-processes "$(($(nproc) / 4))"
```

As usual, specific tests can be run in meson by appending the name of the test
which is usually the name of the directory e.g.

```shell
$ mkosi -f box -- meson test -C build --setup=integration -v TEST-01-BASIC
```

See `mkosi -f box -- meson introspect build --tests` for a list of tests.

To interactively debug a failing integration test, the `--interactive` option
(`-i`) for `meson test` can be used. Note that this requires meson v1.5.0 or
newer:

```shell
$ mkosi -f box -- meson test -C build --setup=integration -i TEST-01-BASIC
```

Due to limitations in meson, the integration tests do not yet depend on the
mkosi target, which means the mkosi target has to be manually rebuilt before
running the integration tests. To rebuild the image and rerun a test, the
following command can be used:

```shell
$ mkosi -f box -- meson compile -C build mkosi && mkosi -f box -- meson test -C build --setup=integration -v TEST-01-BASIC
```

The integration tests use the same mkosi configuration that's used when you run
mkosi in the systemd reposistory, so any local modifications to the mkosi
configuration (e.g. in `mkosi/mkosi.local.conf`) are automatically picked up and used
by the integration tests as well.

## Iterating on an integration test

To iterate on an integration test, let's first get a shell in the integration test environment by running
the following:

```shell
$ mkosi -f box -- meson compile -C build mkosi && mkosi -f box -- meson test -C build --setup=shell -i TEST-01-BASIC
```

This will get us a shell in the integration test environment after booting the machine without running the
integration test itself. After booting, we can verify the integration test passes by running it manually,
for example with `systemctl start TEST-01-BASIC`.

Now you can extend the test in whatever way you like to add more coverage of existing features or to add
coverage for a new feature. Once you've finished writing the logic and want to rerun the test, run the
the following on the host:

```shell
$ mkosi -R
```

This will rebuild the distribution packages without rebuilding the entire integration test image. Next, run
the following in the integration test machine:

```shell
$ systemctl soft-reboot
$ systemctl start TEST-01-BASIC
```

A soft-reboot is required to make sure all the leftover state from the previous run of the test is cleaned
up by soft-rebooting into the btrfs snapshot we made before running the test. After the soft-reboot,
re-running the test will first install the new packages we just built, make a new snapshot and finally run
the test again. You can keep running the loop of `mkosi -R`, `systemctl soft-reboot` and
`systemctl start ...` until the changes to the integration test are working.

If you're debugging a failing integration test (running `meson test --interactive`),
there's no need to run `systemctl start ...`, running `systemctl soft-reboot` on its own is sufficient to
rerun the test.

### Configuration variables

`TEST_NO_QEMU=1`: Don't run tests under qemu.

`TEST_PREFER_QEMU=1`:  Run all tests under qemu.

`TEST_NO_KVM=1`: Disable qemu KVM auto-detection (may be necessary when you're
trying to run the *vanilla* qemu and have both qemu and qemu-kvm installed)

`TEST_MKOSI_ARGS=options`: Extra options (split like a shell command line)
passed to the `mkosi` invocation that launches the test image, without
affecting the image build. Only the `--option=value` syntax is accepted. For example,
`TEST_MKOSI_ARGS="--format=directory --output-dir=build/mkosi.output.dir"`
boots the test container from a directory format output (which has to be built
beforehand, into a separate output directory), allowing boot mode tests to run
in environments that can't dissect disk images, such as unprivileged
containers, where loop devices and udev are not available.

`TEST_BIND_DIRS=directories`: Host directories (split like a shell command
line) to bind read-only into the test container in nspawn boot mode, each at
`/work/<basename>`.

`TEST_MATCH_SUBTEST=subtest`:  If the test makes use of `run_subtests` use this
variable to provide a POSIX extended regex to run only subtests matching the
expression.

`TEST_MATCH_TESTCASE=testcase`: Same as $TEST_MATCH_SUBTEST but for subtests
that make use of `run_testcases`.

`TEST_SKIP`: takes a space separated list of tests to skip.

`TEST_SKIP_SUBTEST=subtest`: takes a space separated list of subtests to skip.

`TEST_SKIP_TESTCASE=testcase`: takes a space separated list of testcases to skip.

`TEST_SAVE_JOURNAL=0|1|fail`: When `0`, journal file will be removed on exit.
When `1`, journal file will be saved at `$BUILD_DIR/test/journal`. When `fail`,
journal file will be saved only when the test is failed. Defaults to `fail`.

`TEST_JOURNAL_USE_TMP=1`: Write test journal to `/tmp` while the test is in
progress and only move the journal to its final location in the build directory
(`$BUILD_DIR/test/journal`) when the test is finished.

### Resolving EFI program counters in TEST-86

On SMBIOS-capable test VMs, `--vm-boot-diagnostics` requests the firmware's loaded-image map from
systemd-stub on each boot. The stub logs the relocated base, size and device path before loading the
kernel, then logs the inner kernel's address once it is loaded. It does not expose the map in
confidential VMs. On the Secure Boot key-enrollment boot, systemd-boot prints the firmware image map
itself, marks entry to and return from the two-second key wait, and logs immediately before requesting
the cold reset. QEMU logs CPU resets independently of guest output.

The host collects two vCPU samples with instructions at the sampled PCs and QEMU/swtpm backtraces
after two minutes without new journal entries. It also collects a final snapshot about a minute before
the Meson timeout, even if the journal is empty or still growing. When overriding Meson's
`--timeout-multiplier` locally, set `TEST_TIMEOUT_MULTIPLIER` to the same value (CI does this automatically).
A nonpositive multiplier disables the final snapshot, not the inactivity diagnostics.

The failed CI job reports matching images and offsets. To repeat the lookup with the full Meson log
from the failure artifact:

```shell
python3 tools/qemu_monitor.py --resolve-efi-pcs meson-logs/testlog-integration.txt
```

On x86-64, a sample briefly pauses a running VM so the PC, registers and stack word describe the same
instruction. At the observed OVMF byte-write helper (`mov [rcx], dl; ret`), it records the destination
`RCX`, its TPM TIS locality and register offset if applicable, and the 64-bit return address at `[RSP]`.
The helper is recognized from raw instruction bytes even when QEMU has no disassembler. The report
resolves the return address against the same boot's EFI map when available. It points **after** the
call instruction. The sampler does not dump TPM payload bytes or the rest of the guest stack.

An OVMF `FvFile(GUID)` identifies the module by the `FILE_GUID` in its EDK2 `.inf` file. The reported
offset is the sampled PC minus the image base, not an absolute address to reuse on another boot.

### Do QMP status queries unstick TEST-86?

Set `TEST_QMP_PROBE_ARM=none` or `status` to replace the normal watchdog for a non-interactive
TEST-86 VM. Both arms check the guest journal cursor and mark 120 and 240 seconds of the **same**
inactivity. `none` samples host thread state through procfs: QEMU has the same monitor socket, but
the watchdog never connects to it. `status` connects and issues `query-status` at each checkpoint. Neither arm
reads registers, pauses the VM, attaches GDB, starts bpftrace, or takes a final snapshot. New
journal entries rearm both checkpoints; a failed query is reported, not retried.

The earlier `pc` arm remains available locally: it behaves like `status`, but also reads the live
`$pc` of vCPU 0 at the second checkpoint. Leaving the variable unset selects the normal watchdog,
not the passive control.

To repeat the earlier paired experiment locally with the same runner and built test image:

```shell
TEST_QMP_PROBE_ARM=none TEST_TPM_TIMING=0 meson test -C build --setup=integration --logbase=qmp-none TEST-86-MULTI-PROFILE-UKI
TEST_QMP_PROBE_ARM=status TEST_TPM_TIMING=0 meson test -C build --setup=integration --logbase=qmp-status TEST-86-MULTI-PROFILE-UKI
python3 tools/qemu_monitor.py --report-probe-trial build/meson-logs/qmp-none-integration.txt
python3 tools/qemu_monitor.py --report-probe-trial build/meson-logs/qmp-status-integration.txt
```

The timeline brackets receipt of Linux console output between host monotonic timestamps, normally
five seconds apart. Starting at the 120-second checkpoint, compare when Linux output or journal
progress resumes after the status query versus the passive marker. Only stalls that persist to
240 seconds contribute a second observation. A run that never reaches a checkpoint does not test
the effect of a query.

### Capturing a delayed TPM completion in TEST-86

The `dbg` mkosi workflow uses the full distribution matrix and normal Meson deadlines. QEMU-enabled jobs
repeat TEST-86 until a real test failure, 50 boots, or a three-hour iteration budget. A `TEST_NO_QEMU`
job runs its normal skip once. The first boot verifies the `no-io-uring` fallback, the second tests
`auto`, and every third boot uses the **original** disk and QEMU configuration, untraced. The
comparison order reverses each round. Neither arm opens QMP, pauses the guest, or attaches GDB.
A healthy boot is not a failure just because nothing stalled.

[Upstream QEMU issue 4581](https://gitlab.com/qemu-project/qemu/-/work_items/4581) reports firmware TPM
stalls with the GLib/io_uring FD monitor introduced in QEMU 10.2, but not when QEMU falls back to
epoll. TEST-86 observed a ~65s wait **after** the TPM worker returned. To test whether the same backend
explains that wait, `TEST_QEMU_FDMON=auto|no-io-uring` uses the same QEMU binary and `file.aio=threads`
in both comparison boots. mkosi otherwise explicitly requires io_uring for its disks. Only the latter
boot makes `io_uring_setup` return `EPERM`, only in the QEMU process. No host sysctl, other process,
or guest policy changes. If this control is unavailable the job still runs the native configuration.
Working BPF probes are used on **both** comparison boots, or neither. Procfs reports ring descriptors
and SQ/CQ positions; the trace identifies the FD monitor actually called on the TPM AioContext. An
open eventpoll descriptor is not by itself proof that the TPM used epoll.

For a local comparison, install the launcher in the **Meson build directory used to build the image**,
as CI does: `install -m755 test/integration-tests/test-86-qemu.py build/qemu-system-x86_64`.
The Meson `mkosi` target already saves this directory in `ExtraSearchPaths=`. Passing a different
`--extra-search-path` when booting a previously built image does not override its saved setting.
Without `TEST_QEMU_FDMON`, the launcher execs the real QEMU without changing its arguments.
CI checks the requested mode, launcher marker and actual descriptor inventory on every comparison boot,
independently of bpftrace. Invalid evidence stops the job; a verified `auto` with no io_uring descriptors
leaves only native boots to run.

`TEST_QMP_PROBE_ARM=capture` with `TEST_TPM_TIMING=1` traces the VM by PID from startup. After a TPM
worker returns, QEMU's thread pool schedules its completion bottom half (BH). The trace follows the
worker's call to `qemu_bh_schedule()`, including whether it calls `event_notifier_set()` and the result,
the first dispatch of the matching pool BH, removal of the **specific TPM request** from that pool,
and the TIS callback. An omitted notifier call is not itself a lost wakeup: QEMU need not write the
eventfd when its event loop is not sleeping.

If delivery is still pending after two seconds, bpftrace records the main thread's current poll start
and timeout, and its **last** blocking scheduler stack (not necessarily its current stack). The wrapper
then samples QEMU/swtpm thread state, wait channels, scheduler accounting and kernel stacks from procfs,
plus the notifier's eventfd count if the worker wrote one. A second sample at ten seconds distinguishes
a thread still asleep from one consuming CPU or stuck on a run queue. Timestamps use `CLOCK_MONOTONIC`.
Both arms also sample a quiet startup at 30 seconds and journal inactivity at 120 and 240 seconds,
so a hang before the first TPM command or on a host without BPF still leaves evidence.

The `stall-capture` artifact includes per-attempt logs even on success. To replay a traced boot:

```shell
cat meson-logs/test86-capture-auto-2-integration.txt meson-logs/test86-capture-auto-2-tpm.log |
    python3 tools/qemu_monitor.py --report-stall-capture /dev/stdin
```

The report measures worker return to callback even when the guest made journal progress and no live
snapshot was taken. Times for the intermediate steps are relative to that worker return. A callback
can race the scheduling function's return, and a pool BH already dispatching other work can pick up
the request. Missing probes are not evidence of a particular wait. Exit 77 means no overdue handoff,
not a failed TEST-86.

### Timing TPM commands in TEST-86

`TEST_TPM_TIMING=1` starts a PID-scoped `bpftrace` alongside the x86-64 diagnostic VM. The `dbg`
matrix requests bpftrace in the KVM tools trees except Nura, and checks whether each can trace its
packaged QEMU before enabling it. This requires host tracing privileges, QEMU's
`qemu:tpm_tis_mmio_write` and `qemu:tpm_tis_mmio_write_data2send` USDT probes, and the QEMU backend
dispatch, worker, AIO and TIS completion symbols and thread-pool submit/complete USDT probes. Backend lifecycle events are recorded
independently of FIFO timing, including the worker TID. FIFO timing starts at the first reset, abort or
completion observed so the tracer cannot mistake a partial command for a whole one. A reset or abort
discards the in-flight FIFO timing.

The per-attempt `meson-logs/TEST-86-MULTI-PROFILE-UKI-1-tpm-timing.log` is included in the existing
failure artifact and includes tracer errors if attachment failed. `fifo_to_go_us` measures the time
from the first accepted FIFO write to the `STS_GO` register write that dispatched that command.
`go_to_complete_us` runs from the same write to QEMU's
TIS backend completion callback, including worker scheduling and delivery of the response to QEMU.
It is **not** time spent exclusively inside swtpm. A final `first_fifo_ns` without `go_ns`, or
`go_ns` without `complete_ns`, locates an unfinished transfer. The trace never logs payload bytes.

To check probe support and validate both intervals on the host, run this from the repository root in
a privileged shell. It starts a disposable QEMU and swtpm (no guest image or hardware TPM required),
introduces a 125 ms FIFO delay and holds swtpm for 250 ms after worker entry. In **this disposable
fixture only**, it stops the QEMU main thread while allowing the worker to return and post its BH;
it waits for the two-second overdue marker before resuming the main thread and checking delivery:

```shell
python3 test/test-qemu-tpm-timing.py
```

To attach to an existing VM instead, run in a privileged host shell, substituting its numeric QEMU PID:

```shell
python3 tools/qemu_monitor.py --trace-tpm QEMU_PID
```

Stop with Ctrl-C to see the summary. Do not start a second tracer if `TEST_TPM_TIMING=1` is already
collecting timings for that VM.

## Confidential computing (coco) tests

Tests that exercise systemd inside a confidential VM (currently `TEST-94-COCO`)
launch a real Intel TDX or AMD SEV-SNP guest with `systemd-vmspawn --coco=`. They
only run on a coco-capable host and skip everywhere else. A confidential VM cannot
be nested, so these tests run in boot (nspawn) mode on a bare-metal coco host,
as root. The host must have coco enabled in firmware and in the kernel (for SEV-SNP
e.g. `kvm_amd.sev_snp=1`, with `/dev/sev` accessible). On a host without the requested
technology, or when running in `mkosi vm` mode, the tests are skipped.

Inside each guest, `guest-test-runner.sh` runs the guest-side checks and reports
their results back to the host over a vsock socket, while the guest's overall
pass/fail is relayed separately through its exit status. The host side collects
both to produce the subtest result.

```
meson test
  └─ integration-test-wrapper.py
      └─ mkosi boot  ──►  systemd-nspawn container
          └─ TEST-94-COCO.sh
              └─ TEST-94-COCO.*.sh
                  └─ systemd-vmspawn --coco=<type>  ──►  confidential VM
                          └─ guest-test-runner.sh
```

Verifying SNP attestation reports requires the AMD certificate chain, fetched
once on the host into a directory named `snp-certs` and passed to the test via
`TEST_BIND_DIRS=/path/to/snp-certs`. The VCEK is per-machine and derived from
an attestation report of this host, e.g. one generated with `snpguest report`
in a manually booted SNP guest:

```shell
$ snpguest fetch ca pem snp-certs <processor-model>
$ snpguest fetch vcek pem snp-certs <attestation-report>
```

## Running the integration tests without building systemd from source

If you want to run the integration tests against prebuilt systemd packages,
first add the following to `mkosi/mkosi.local.conf` to stop mkosi from building
systemd packages from source:

```conf
[Build]
Environment=NO_BUILD=1
```

You'll then probably want to use the `PackageDirectories=` or `SandboxTrees=`
options to provide mkosi with a directory containing the systemd packages or a
repository file that points to a repository with the systemd packages that
should be installed.

If the rpms are installed on the host system that the tests are running on,
you'll probably want to disable usage of the tools tree so that the tools from
the host system are used to build the image by adding the following to
`mkosi/mkosi.local.conf`:

```conf
[Build]
ToolsTree=
```

On the other hand, if the rpms are available but not installed on the host
system, you'll want to make sure they're installed into the mkosi tools tree so
that they're used to build the image by again using either
`PackageDirectories=` or `SandboxTrees=`, but this time in
`mkosi/mkosi.tools.conf/mkosi.local.conf` instead of `mkosi/mkosi.local.conf`.

Finally, we'll make use of the standalone mode of running the integration tests
to avoid having to install any build dependencies.

```sh
$ mkosi -f box -- meson setup testsuite test/integration-tests/standalone
$ mkosi -f
$ mkosi box -- meson test -C testsuite --num-processes "$(($(nproc) / 4))"
```

### SELinux AVCs

To have `TEST-06-SELINUX` check for SELinux denials, write the following to
`mkosi/mkosi.local.conf`:

```conf
[Runtime]
KernelCommandLineExtra=systemd.setenv=TEST_SELINUX_CHECK_AVCS=1
```

## Ubuntu CI

New PRs submitted to the project are run through regression tests, and one set
of those is the 'autopkgtest' runs for several different architectures, called
'Ubuntu CI'.  Part of that testing is to run all these tests.

Known issues affecting the infrastructure/testbed can be seen on this Ubuntu page:

https://discourse.ubuntu.com/t/autopkgtest-service/34490

In case a test fails, the full set of artifacts, including the journal of the
failed run, can be downloaded from the artifacts.tar.gz archive which will be
reachable in the same URL parent directory as the logs.gz that gets linked on
the Github CI status.

The log URL can be derived following a simple algorithm, however the test
completion timestamp is needed and it's not easy to find without access to the
log itself. For example, a noble s390x job started on 2024-03-23 at 02:09:11
will be stored at the following URL:

https://autopkgtest.ubuntu.com/results/autopkgtest-noble-upstream-systemd-ci-systemd-ci/noble/s390x/s/systemd-upstream/20240323_020911_e8e88@/log.gz

Fortunately a list of URLs listing file paths for recently completed test runs
is available at:

https://autopkgtest.ubuntu.com/results/autopkgtest-noble-upstream-systemd-ci-systemd-ci/

paths listed at this URL can be appended to the URL to download them. Unfortunately
there are too many results and the web server cannot list them all at once. Fortunately
there is a workaround: copy the last line on the page, and append it to the URL, with
a '?marker=' prefix, and the web server will show the next page of results. For example:

https://autopkgtest.ubuntu.com/results/autopkgtest-noble-upstream-systemd-ci-systemd-ci/?marker=noble/amd64/s/systemd-upstream/20240616_211635_5993a@/result.tar

The 5 characters at the end of the last directory are not random, but the first
5 characters of a SHA1 hash generated based on the set of parameters given to
the build plus the completion timestamp, such as:

```shell
$ echo -n 'systemd-upstream {"build-git": "https://github.com/systemd/systemd-deb.git#deb/main", "env": ["UPSTREAM_REPO=https://github.com/systemd/systemd.git", "CFLAGS=-O0", "DEB_BUILD_PROFILES=pkg.systemd.upstream noudeb", "TEST_UPSTREAM=1", "CONFFLAGS_UPSTREAM=--werror -Dslow-tests=true", "UPSTREAM_PULL_REQUEST=31444", "GITHUB_STATUSES_URL=https://api.github.com/repos/systemd/systemd/statuses/c27f600a1c47f10b22964eaedfb5e9f0d4279cd9"], "ppas": ["upstream-systemd-ci/systemd-ci"], "submit-time": "2024-02-27 17:06:27", "uuid": "02cd262f-af22-4f82-ac91-53fa5a9e7811"}' | sha1sum | cut -c1-5
```

To add new dependencies or new binaries to the packages used during the tests,
a pull request can be sent to: https://github.com/systemd/systemd-deb
targeting the 'deb/main' branch.

The cloud-side infrastructure, that is hooked into the Github interface, is
located at:

https://git.launchpad.net/autopkgtest-cloud/

A generic description of the testing infrastructure can be found at:

https://wiki.ubuntu.com/ProposedMigration/AutopkgtestInfrastructure

In case of infrastructure issues with this CI, things might go wrong in two
places:

- starting a job: this is done via a Github webhook, so check if the HTTP POST
  are failing on https://github.com/systemd/systemd/settings/hooks
- running a job: all currently running jobs are listed at
  https://autopkgtest.ubuntu.com/running#pkg-systemd-upstream in case the PR
  does not show the status for some reason
- reporting the job result: this is done on Canonical's cloud infrastructure, if
  jobs are started and running but no status is visible on the PR, then it is
  likely that reporting back is not working

The CI job needs a PPA in order to be accepted, and the
upstream-systemd-ci/systemd-ci PPA is used. Note that this is necessary even
when there are no packages to backport, but by default a PPA won't have a
repository for a release if there are no packages built for it. To work around
this problem, when a new empty release is needed the mark-suite-dirty tool from
the https://git.launchpad.net/ubuntu-archive-tools can be used to force the PPA
to publish an empty repository, for example:

```shell
$ ./mark-suite-dirty -A ppa:upstream-systemd-ci/ubuntu/systemd-ci -s noble
```

will create an empty 'noble' repository that can be used for 'noble' CI jobs.

For infrastructure help (e.g.: Github token refresh) a bug can be filed at:
https://launchpad.net/auto-package-testing or an email can be sent to the
ubuntu-quality mailing list: https://lists.ubuntu.com/mailman/listinfo/ubuntu-quality

Given access to the shared secret, tests can be re-run using the generic
retry-github-test tool:

https://git.launchpad.net/autopkgtest-cloud/tree/charms/focal/autopkgtest-cloud-worker/autopkgtest-cloud/tools/retry-github-test

A wrapper script that makes it easier to use is also available:

https://piware.de/gitweb/?p=bin.git;a=blob;f=retry-gh-systemd-Test

## Manually running a part of the Ubuntu CI test suite

In some situations one may want/need to run one of the tests run by Ubuntu CI
locally for debugging purposes. For this, you need a machine (or a VM) with
the same Ubuntu release as is used by Ubuntu CI (Jammy ATTOW).

First of all, clone the deb packaging repository and sync it with the code of
the PR (set by the `$UPSTREAM_PULL_REQUEST` env variable) you'd like to debug:

```shell
$ git clone https://github.com/systemd/systemd-deb.git
$ cd systemd-deb
$ git checkout ci/v<XYZ>-stable
$ TEST_UPSTREAM=1 UPSTREAM_PULL_REQUEST=12345 ./debian/extra/checkout-upstream
```

Now install necessary build & test dependencies:

```shell
# PPA with some newer Ubuntu packages required by upstream systemd
$ add-apt-repository -y --enable-source ppa:upstream-systemd-ci/systemd-ci
$ apt build-dep -y systemd
$ apt install -y autopkgtest fakemachine qemu-system-x86
```

Build systemd deb packages with debug info:

```shell
$ TEST_UPSTREAM=1 DEB_BUILD_OPTIONS="nocheck nostrip noopt pkg.systemd.upstream" dpkg-buildpackage -us -uc -b
$ cd ..
```

Prepare a testbed image for autopkgtest (tweak the release as necessary):

```shell
$ autopkgtest-buildvm-ubuntu-cloud --ram-size 1024 -v -a amd64 -r noble
```

And finally run the autopkgtest itself:

```shell
$ autopkgtest -o logs *.deb systemd/ \
              --env=TEST_UPSTREAM=1 \
              --timeout-factor=3 \
              --test-name=boot-and-services \
              --shell-fail \
              -- autopkgtest-virt-qemu --cpus 4 --ram-size 2048 autopkgtest-noble-amd64.img
```

where `--test-name=` is the name of the test you want to run/debug. The
`--shell-fail` option will pause the execution in case the test fails and shows
you the information how to connect to the testbed for further debugging.

## Running Coverity locally

Note: this requires a Coverity license, as the public tool
[tarball](https://scan.coverity.com/download) doesn't contain cov-analyze and
friends, so the usefulness of this guide is somewhat limited.

Debugging certain pesky Coverity defects can be painful, especially since the
OSS Coverity instance has a very strict limit on how many builds we can send it
per day/week, so if you have an access to a non-OSS Coverity license, knowing
how to debug defects locally might come in handy.

After installing the necessary tooling we need to populate the emit DB first:

```shell
$ rm -rf build cov
$ meson setup build -Dman=false
$ cov-build --dir=./cov ninja -C build
```

From there it depends if you're interested in a specific defect or all of them.
For the latter run:

```shell
$ cov-analyze --dir=./cov --wait-for-license
```

If you want to debug a specific defect, telling that to cov-analyze speeds
things up a bit:

```shell
$ cov-analyze --dir=./cov --wait-for-license --disable-default --enable ASSERT_SIDE_EFFECT
```

The final step is getting the actual report which can be generated in multiple
formats, for example:

```shell
$ cov-format-errors --dir ./cov --text-output-style multiline
$ cov-format-errors --dir=./cov --emacs-style
$ cov-format-errors --dir=./cov --html-output html-out
```

Which generate a text report, an emacs-compatible text report, and an HTML
report respectively.

Other useful options for cov-format-error include `--file <file>` to filter out
defects for a specific file, `--checker-regex DEFECT_TYPE` to filter our only a
specific defect (if this wasn't done already by cov-analyze), and many others,
see `--help` for an exhaustive list.

## Code coverage

We have a daily cron job in Github Actions which runs all unit and integration
tests, collects coverage using gcov/lcov, and uploads the report to
[Coveralls](https://coveralls.io/github/systemd/systemd). In order to collect
the most accurate coverage information, some measures have to be taken regarding
sandboxing, namely:

 - ProtectSystem= and ProtectHome= need to be turned off
 - the coverage files (*.gcda) files need to be present in the image and need
   to be writable by all processes

The first point is relatively easy to handle and is handled automagically by
mkosi by creating the necessary dropins when `COVERAGE=1` is passed via the
`Environment=` setting.

Making the coverage files accessible and writable to _everything_ is achieved by
pre-creating all the files and making them world readable and writable. However,
this is not enough in some cases, like for services that use DynamicUser=yes,
since that implies ProtectSystem=strict that can't be turned off. A solution to
this is to use `ReadWritePaths=/coverage`, which works for the majority of
cases, but can't be turned on globally, since ReadWritePaths= creates its own
mount namespace which might break some services. Hence, the
`ReadWritePaths=/coverage` is enabled for all services with the `test-` prefix
(i.e. test-foo.service or test-foo-bar.service), both in the system and the user
managers.

So, if you're considering writing an integration test that makes use of
`DynamicUser=yes`, or other sandboxing stuff that implies it, please prefix the
test unit (be it a static one or a transient one created via systemd-run), with
`test-`, unless the test unit needs to be able to install mount points in the
main mount namespace - in that case use `IGNORE_MISSING_COVERAGE=yes` in the
test definition (i.e. `TEST-*-NAME/test.sh`), which will skip the post-test
check for missing coverage for the respective test.

## Fuzzers

systemd includes fuzzers in `src/fuzz/` that use libFuzzer and are automatically
run by [OSS-Fuzz](https://github.com/google/oss-fuzz) with sanitizers. To add a
fuzz target, create a new `src/fuzz/fuzz-foo.c` file with a
`LLVMFuzzerTestOneInput` function and add it to the list in
`src/fuzz/meson.build`.

Whenever possible, a seed corpus and a dictionary should also be added with new
fuzz targets. The dictionary should be named `src/fuzz/fuzz-foo.dict` and the
seed corpus should be built and exported as `$OUT/fuzz-foo_seed_corpus.zip` in
`tools/oss-fuzz.sh`.

The fuzzers can be built locally by running `tools/oss-fuzz.sh`, or by running:

```sh
CC=clang CXX=clang++ \
meson setup build-libfuzz -Dllvm-fuzz=true -Db_sanitize=address,undefined -Db_lundef=false \
-Dc_args='-fno-omit-frame-pointer -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION'
ninja -C build-libfuzz fuzzers
```

Each fuzzer then can be then run manually together with a directory containing
the initial corpus:

```
export UBSAN_OPTIONS=print_stacktrace=1:print_summary=1:halt_on_error=1
build-libfuzz/fuzz-varlink-idl test/fuzz/fuzz-varlink-idl/
```

Note: the `halt_on_error=1` UBSan option is especially important, otherwise the
fuzzer won't crash when undefined behavior is triggered.

You should also confirm that the fuzzers can be built and run using
[the OSS-Fuzz toolchain](https://google.github.io/oss-fuzz/advanced-topics/reproducing/#building-using-docker):

```sh
path_to_systemd=...

git clone --depth=1 https://github.com/google/oss-fuzz
cd oss-fuzz

for sanitizer in address undefined memory; do
for engine in libfuzzer afl honggfuzz; do
./infra/helper.py build_fuzzers --sanitizer "$sanitizer" --engine "$engine" \
--clean systemd "$path_to_systemd"

./infra/helper.py check_build --sanitizer "$sanitizer" --engine "$engine" \
-e ALLOWED_BROKEN_TARGETS_PERCENTAGE=0 systemd
done
done

./infra/helper.py build_fuzzers --clean --architecture i386 systemd "$path_to_systemd"
./infra/helper.py check_build --architecture i386 -e ALLOWED_BROKEN_TARGETS_PERCENTAGE=0 systemd

./infra/helper.py build_fuzzers --clean --sanitizer coverage systemd "$path_to_systemd"
./infra/helper.py coverage --no-corpus-download systemd
```

If you find a bug that impacts the security of systemd, please follow the
guidance in [CONTRIBUTING.md](/CONTRIBUTING) on how to report a security
vulnerability.

For more details on building fuzzers and integrating with OSS-Fuzz, visit:

- [Setting up a new project - OSS-Fuzz](https://google.github.io/oss-fuzz/getting-started/new-project-guide/)
- [Tutorials - OSS-Fuzz](https://google.github.io/oss-fuzz/reference/useful-links/#tutorials)
