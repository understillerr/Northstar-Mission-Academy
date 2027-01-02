# My work

Your own work lives here, one folder per module, named like its folder in `Lessons`.

- `<module folder>\` : the hand-in for that module's Mission. Each folder has a `00_HAND_IN_HERE.txt` note. The app
  writes two pages there from what you typed. A page that you changed yourself is never replaced.
- `progress.json` : written by the app (Save at the top of every page): lessons read, your notes,
  Mission attempts. If it already exists, the app merges it with yours before writing. Text that was
  changed or deleted only in the file since your last save replaces yours, and so does a longer text that contains all
  of yours. Otherwise yours stays in place and the other text is listed in Progress & backup.
- `progress.previous.json` : the `progress.json` that the last save replaced.
- `progress.before-clear-<date>.json` : the `progress.json` you left behind when you cleared your progress and chose to
  start over. Delete it when you are sure. To go back to it, import it on Progress & backup.
- `progress.from-newer-copy-<date>.json` : the `progress.json` of a newer copy of the course, kept when you chose to save
  over it from an older copy.
- `templates\` : evidence, incident, architecture decision, custody log and risk register templates. Copy one into
  a module folder before you fill it in.

## Moving to a new copy of the course

Save and export in the old copy first. Extract the new copy into a folder of its own, copy what is in the old `My_Work`
into the new one, and skip files that are there already. `Read_Me_First.txt` has every step under "Coming from an older copy".

The course checks treat any file inside a module folder, `progress.json`, `progress.previous.json`, `progress.before-clear-<date>.json`
and `progress.from-newer-copy-<date>.json`, as yours. Files anywhere else in the
course that are not part of the course fail the package check.
