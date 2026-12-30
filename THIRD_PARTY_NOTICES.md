# Third-Party Notices

OtterlyDeceptive is licensed under the GNU Affero General Public License v3.0 only (`AGPL-3.0-only`). The following third-party components are redistributed in its binaries or container images. Their full upstream copyright, licence, and attribution texts are retained under `third_party/` and copied into published container images under `/usr/share/doc/otterly-deceptive/`.

## Redistributed components

| Component | Version | Licence | Retained notices |
| --- | --- | --- | --- |
| Go standard library | Go 1.23 builder | BSD-3-Clause and Go patent grant | `third_party/go/LICENSE`, `third_party/go/PATENTS` |
| `gopkg.in/yaml.v3` | 3.0.1 | MIT and Apache-2.0 | `third_party/gopkg.in/yaml.v3/LICENSE`, `third_party/gopkg.in/yaml.v3/NOTICE`, `third_party/licenses/Apache-2.0.txt` |
| `react` | 18.3.1 | MIT | `third_party/npm/react/LICENSE` |
| `react-dom` | 18.3.1 | MIT | `third_party/npm/react-dom/LICENSE` |
| `scheduler` | 0.23.2 | MIT | `third_party/npm/scheduler/LICENSE` |
| `loose-envify` | 1.4.0 | MIT | `third_party/npm/loose-envify/LICENSE` |
| `js-tokens` | 4.0.0 | MIT | `third_party/npm/js-tokens/LICENSE` |
| Distroless static runtime | `static-debian12:nonroot` | Apache-2.0; Debian package terms retained in image | `third_party/distroless/LICENSE`, `/usr/share/doc/*/copyright` |

## Build-only dependencies

Packages marked as `dev` in `web/package-lock.json` are used only while building the dashboard and are not redistributed in OtterlyDeceptive binaries or images. Their licence identifiers are recorded in that lockfile. `gopkg.in/check.v1` appears in `go.sum` as a transitive test dependency of `gopkg.in/yaml.v3`; it is not linked into OtterlyDeceptive binaries.

## Container base

The final runtime and management images use `gcr.io/distroless/static-debian12:nonroot`. Debian package copyright notices supplied by that base image remain under `/usr/share/doc/*/copyright` in the published images.
