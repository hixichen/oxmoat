# Commercial use

Oxmoat is source-available under the
[PolyForm Noncommercial License 1.0.0](LICENSE.md). It is free for:

- personal use, research, experimentation, study and hobby projects;
- charities, schools, public research organisations, public safety and health
  organisations, environmental organisations and government institutions.

**Any commercial use needs a paid commercial license.** That includes running
Oxmoat on infrastructure that serves a business (production or not), shipping it
inside a commercial product or appliance, or offering it as part of a paid service.

To get a commercial license, open an issue titled "Commercial license" at
<https://github.com/hixichen/oxmoat/issues> or contact the author through the
GitHub profile <https://github.com/hixichen>. Include your organisation, the
number of nodes, and how you plan to use Oxmoat. A company that wants to
evaluate Oxmoat before buying can ask for a time-limited evaluation license the
same way.

## What is under which license

| Part | License | Why |
|---|---|---|
| Agent, CLI, `oxmoat-core`, deploy files, docs, policies, test bed | PolyForm Noncommercial 1.0.0 (`LICENSE.md`) | the product |
| eBPF kernel programs: `oxmoat-ebpf`, `oxmoat-ebpf-fmod`, `oxmoat-ebpf-c` sources and headers | GPL-2.0-only (`LICENSES/GPL-2.0-only.txt`) | the kernel only allows GPL-only helpers and BPF LSM programs to GPL-compatible programs |
| `oxmoat-common` (structs shared by the agent and the kernel programs) | PolyForm Noncommercial 1.0.0 OR GPL-2.0-only | it is compiled into both |
| `oxmoat-ebpf-c/include/bpf/` (libbpf headers) | LGPL-2.1 OR BSD-2-Clause | upstream libbpf |
| `third_party/gvisor/` | Apache-2.0 | upstream gVisor |

The GPL-2.0 kernel programs are free for any use, commercial included, under the
GPL's terms. They do nothing without the agent that loads them, and the agent is
covered by the noncommercial license.

Versions published before this change (up to and including 0.2.0) were released
under MIT OR Apache-2.0, and those grants stay valid for those versions.
