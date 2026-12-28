# The interface

`aegis-ui`, in C++20 with Qt 6 and Kirigami. It is a sibling of
[merlon-taskmanager](https://github.com/merl-os/merlon-taskmanager) and follows the same conventions: the layout is that of
Windows 11, and the controls, colours and fonts are those of the global theme of Plasma. **No look of our own is copied here**:
a control that needs to change is changed in the theme.

```sh
scripts/dev-container.sh ui --offline       # builds it, into target/release
scripts/dev-container.sh test --offline     # the tests of the engine and of the interface
ui/scripts/shots.sh <folder> [page…]        # screenshots with real data, in an isolated session
ui/scripts/sandbox.sh <folder> <command…>   # anything else in that session
```

| Folder | Contents |
| --- | --- |
| `../crates/aegis-capi` | The engine for this program: `aegis_call(method, json)` answers with JSON |
| `src/core` | What is shown for each answer of the engine, without interface: it has unit tests |
| `src/app` | The window. `Source` reads from the engine in another thread, and `Security` makes the changes |
| `src/app/qml` | The pages (`…Page`), their parts (`…Part`) and the shared pieces |
| `autotests` | The tests. `windowtest` opens every page with made-up answers |
| `po` | The translations of the interface, by hand; the texts of the engine are in `../po` |

## Good to know

- Nothing is decided in the C library: what the engine says goes to `src/core`, and from there to the pages.
- A `Source` only reads while it is `active`, so that the pages that are not on screen do no work.
- `aegis-ui --ask-connections` is only for `aegis-watchd`: it shows the questions of the firewall that arrive in its input, a line of
  JSON for each, and writes the answers in its output (`src/app/connectionprompt.h`).
- A change is applied right away. Polkit asks for the password if it is needed.
- `sandbox.sh` has no system bus, and shows the DNS as read only because of its user namespace. With the real data (`shots.sh`),
  only look: do not click on anything there.
- The translations test fails if a text is missing or left over in a language.
- The installer of `crates/aegis-core` puts the program, its launcher, its icons and its translations in place, also for the
  RPM packages: there is no `cmake --install`.
