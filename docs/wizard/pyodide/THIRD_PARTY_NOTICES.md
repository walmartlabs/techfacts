# Third-party notices: docs/wizard/pyodide

The disconnected wizard loads this copy of the Pyodide runtime when it cannot reach the
jsDelivr CDN. TechFacts redistributes these files without changes.
`wizard/vendor_pyodide_runtime.py` writes this file; do not edit it by hand.

## Pyodide 314.0.6

- Files: `README.md`, `package.json`, `pyodide-lock.json`, `pyodide.asm.mjs`, `pyodide.asm.wasm`, `pyodide.js`, `pyodide.mjs`, `python_stdlib.zip`
- License: MPL-2.0. The text is in `LICENSE-MPL-2.0.txt`.
- Source: https://github.com/pyodide/pyodide

`pyodide.asm.wasm` and `python_stdlib.zip` contain CPython 3.14.2, compiled
with Emscripten 5.0.3. For the other libraries Pyodide builds into the
runtime and their licenses, see the Pyodide source for this version.

## CPython 3.14.2

- License: PSF-2.0. The text is in `LICENSE-CPython.txt`.
- Source: https://github.com/python/cpython

## Emscripten 5.0.3

- License: MIT or University of Illinois/NCSA Open Source License.
- Source: https://github.com/emscripten-core/emscripten

## Python wheels

Each wheel carries its own license text. The table names the file inside the wheel.

| Package | Version | License | License file |
|---|---|---|---|
| annotated-types | 0.7.0 | MIT | `annotated_types-0.7.0.dist-info/licenses/LICENSE` |
| micropip | 0.11.1 | MPL-2.0 | `micropip/_vendored/packaging/LICENSE`, `micropip/_vendored/packaging/LICENSE.APACHE`, `micropip/_vendored/packaging/LICENSE.BSD`, `micropip-0.11.1.dist-info/licenses/LICENSE` |
| pydantic | 2.12.5 | MIT | `pydantic-2.12.5.dist-info/licenses/LICENSE` |
| pydantic_core | 2.41.5 | MIT | `pydantic_core-2.41.5.dist-info/licenses/LICENSE` |
| rich | 14.3.3 | MIT | `rich-14.3.3.dist-info/licenses/LICENSE` |
| typing_extensions | 4.15.0 | PSF-2.0 | `typing_extensions-4.15.0.dist-info/licenses/LICENSE` |
| typing-inspection | 0.4.2 | MIT | `typing_inspection-0.4.2.dist-info/licenses/LICENSE` |
