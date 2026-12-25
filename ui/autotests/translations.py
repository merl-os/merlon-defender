#!/usr/bin/env python3
"""The translation is kept by hand: checks that nothing is missing from it nor left over.

With --missing it writes the entries to add, ready to be translated."""
import pathlib
import re
import sys

root = pathlib.Path(__file__).resolve().parent.parent
string = r'"((?:[^"\\]|\\.)*)"'
single = re.compile(r"\bi18nc\(\s*" + string + r"\s*,\s*" + string)
plural = re.compile(r"\bi18ncp\(\s*" + string + r"\s*,\s*" + string + r"\s*,\s*" + string)
used, wrong = set(), []
for file in sorted((root / "src").rglob("*")):
    if file.suffix not in {".cpp", ".h", ".qml"}:
        continue
    text = file.read_text()
    found = [(context, text, "") for context, text in single.findall(text)] + plural.findall(text)
    used.update(found)
    if len(re.findall(r"\bk?l?i18n\w*\(", text)) != len(found):
        wrong.append(f"{file.relative_to(root)}: a call that is not i18nc(context, text) nor i18ncp(context, one, many)")
entry = re.compile(r"^msgctxt " + string + r"\nmsgid " + string + r"\n(?:msgid_plural " + string + r"\n)?((?:msgstr.*\n?)+)", re.M)
for file in sorted((root / "po").rglob("*.po")):
    entries = [(context, one, many, re.findall(r"^msgstr(?:\[\d\])? " + string, forms, re.M))
               for context, one, many, forms in entry.findall(file.read_text())]
    keys = [e[:3] for e in entries]
    name = file.relative_to(root)
    missing = sorted(used - set(keys))
    if "--missing" in sys.argv:
        for context, one, many in missing:
            forms = f'msgid_plural "{many}"\nmsgstr[0] ""\nmsgstr[1] ""' if many else 'msgstr ""'
            print(f'\nmsgctxt "{context}"\nmsgid "{one}"\n{forms}')
    wrong += [f"{name}: missing: {key}" for key in missing]
    wrong += [f"{name}: not used: {key}" for key in sorted(set(keys) - used)]
    wrong += [f"{name}: twice: {key}" for key in sorted({key for key in keys if keys.count(key) > 1})]
    for _, one, many, forms in entries:
        values = set(re.findall(r"%\d", many or one))
        if len(forms) != (2 if many else 1) or any(not form or set(re.findall(r"%\d", form)) != values for form in forms):
            wrong.append(f"{name}: bad translation: {one}")
if "--missing" not in sys.argv:
    print("\n".join(wrong) or f"{len(used)} strings")
sys.exit(bool(wrong))
