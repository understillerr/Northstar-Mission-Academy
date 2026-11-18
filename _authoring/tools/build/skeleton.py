"""Create one authoring folder per module from the map. Safe to rerun.  python skeleton.py"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lessonlib as L  # noqa: E402

cur, _ = L.load_map()
made = 0
for m in cur['modules']:
    path = os.path.join(L.LESSONS_DIR, L.module_source_folder(m))
    if not os.path.isdir(path):
        os.makedirs(path)
        made += 1
print('%d module folders, %d created' % (len(cur['modules']), made))
