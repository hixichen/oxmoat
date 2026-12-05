# Licensing and commercial use

Oxmoat is licensed under the [GNU Affero General Public License v3.0 only](LICENSE)
(`AGPL-3.0-only`). Anyone, companies included, may use, modify and distribute it under
the AGPL's terms. In short, if you distribute Oxmoat, or a modified version, or let users
interact with a modified version over a network, you must make the complete corresponding
source of that version available under the AGPL.

## Commercial license

If your organisation cannot accept the AGPL's obligations, for example because you ship
Oxmoat inside a proprietary product or appliance, offer a modified version as part of a
hosted service without publishing your changes, or your policy forbids AGPL software, a
commercial license is available.

To ask for one, open an issue titled "Commercial license" at
<https://github.com/hixichen/oxmoat/issues> or contact the author through the GitHub
profile <https://github.com/hixichen>. Include your organisation, the number of nodes, and
how you plan to use Oxmoat.

## What is under which license

| Part | License | Why |
|---|---|---|
| Agent, CLI, `oxmoat-core`, deploy files, docs, policies, test bed | AGPL-3.0-only (`LICENSE`) | the product |
| eBPF kernel programs: `oxmoat-ebpf`, `oxmoat-ebpf-fmod`, `oxmoat-ebpf-c` sources and headers | GPL-2.0-only (`LICENSES/GPL-2.0-only.txt`) | the kernel only allows GPL-only helpers and BPF LSM programs to GPL-compatible programs |
| `oxmoat-common` (structs shared by the agent and the kernel programs) | AGPL-3.0-only OR GPL-2.0-only | it is compiled into both |
| `oxmoat-ebpf-c/include/bpf/` (libbpf headers) | LGPL-2.1 OR BSD-2-Clause | upstream libbpf |
| `third_party/gvisor/` | Apache-2.0 | upstream gVisor |

The kernel programs are separate programs that the agent loads into the kernel; they talk
to it only through BPF maps and the ring buffer.

Versions published before the license change (up to and including 0.2.0) were released
under MIT OR Apache-2.0, and those grants stay valid for those versions.

## Contributions

To keep the commercial license possible, outside contributions are accepted only when the
contributor agrees that the author may also license them commercially. Each pull request
states this agreement in its description.
