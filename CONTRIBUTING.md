# Contributing

Bug reports, fixes and small improvements are welcome.

## Report a bug or suggest a feature

[Open an issue](https://github.com/kevin-coder25/sentinel-os-lite/issues/new/choose) and pick the matching form. For a security problem, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

Before attaching logs or screenshots, remove serial numbers, UUIDs, host names and private paths.

## Make a change

1. Fork the repository and create a branch from `main`.
2. Build the project with the steps in the [README](README.md#build-from-source).
3. Make one focused change, and add or update a test when behaviour changes.
4. Run the core tests:

   ```bash
   ./build/cpp/test_sentinel_core
   QT_QPA_PLATFORM=offscreen python3 -m unittest discover -s tests -p "test_python_*.py" -v
   ```

5. Open a pull request that says what changed and why. The same tests run automatically.

If you change the desktop app or the server, also run the desktop and end-to-end tests listed in the [README](README.md#tests).

## Project rules

- The C++ core and .NET server treat compiler warnings as errors.
- Do not add third-party pip, NuGet or CDN packages. PyQt6 is the only separate Python dependency.
- Never commit signing keys, `auth.json`, databases or hardware caches.
