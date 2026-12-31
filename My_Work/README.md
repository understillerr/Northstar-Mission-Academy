# My work

Your own work lives here, one folder per module, named like its folder in `Lessons`.

- `<module folder>\` : the hand-in for that module's Mission. Each folder has a `00_HAND_IN_HERE.txt` note.
- `progress.json` : written by the app (Progress & backup, Save to course folder): lessons read, your notes,
  Mission attempts. If it already exists, the app merges it with yours before writing; where both hold different
  text, yours stays in place and the other is listed in Progress & backup.
- `progress.previous.json` : the `progress.json` that the last save replaced.
- `templates\` : evidence, incident, architecture decision, custody log and risk register templates. Copy one into
  a module folder before you fill it in.

The course checks treat any file inside a module folder, `progress.json` and `progress.previous.json`, as yours. Files anywhere else in the
course that are not part of the course fail the package check.
