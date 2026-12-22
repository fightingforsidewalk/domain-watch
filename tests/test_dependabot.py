"""The dependency updater's waiting period. Run from the repository root:
python3 -m unittest discover -s tests

.github/dependabot.yml must hold every version update back seven days, so a poisoned release
has time to be caught and pulled before it is proposed here. This test fails if the file is
missing, lists no updates, or has any entry under `updates` without

    cooldown:
      default-days: 7

It reads the file with a few lines of its own, standard library only, and understands only the
plain block layout the file is written in. Anything else (inline `{...}` maps, a cooldown it
cannot find where it expects one) counts as no cooldown: the check fails closed."""
import unittest
from pathlib import Path

DEPENDABOT = Path(__file__).resolve().parent.parent / ".github" / "dependabot.yml"
DAYS = 7


def _lines(text):
    """(indent, content) for each line that carries anything, comments dropped."""
    out = []
    for raw in text.splitlines():
        if "\t" in raw:
            raise ValueError("tab in dependabot.yml")
        line = raw.split(" #", 1)[0].rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        out.append((len(line) - len(line.lstrip()), line.strip()))
    return out


def update_entries(text):
    """Each entry of the top-level `updates` list, as a list of (indent, content) lines."""
    lines = _lines(text)
    starts = [i for i, (indent, content) in enumerate(lines) if indent == 0 and content == "updates:"]
    if len(starts) != 1:
        return []
    block = []
    for indent, content in lines[starts[0] + 1:]:
        if indent == 0 and not content.startswith("- "):
            break
        block.append((indent, content))
    if not block:
        return []
    dash = block[0][0]
    entries = []
    for indent, content in block:
        if indent == dash and content.startswith("- "):
            # "- key: value" is the entry's first key, two columns in from the dash
            entries.append([(indent + 2, content[2:].strip())])
        elif indent > dash and entries:
            entries[-1].append((indent, content))
        else:
            raise ValueError(f"cannot read the updates list at: {content}")
    return entries


def cooldown_days(entry):
    """The entry's cooldown default-days as an int, or None when it has no readable one."""
    key_indent = entry[0][0]
    for i, (indent, content) in enumerate(entry):
        if indent == key_indent and content == "cooldown:":
            for child_indent, child in entry[i + 1:]:
                if child_indent <= key_indent:
                    break
                name, _, value = child.partition(":")
                if name.strip() == "default-days":
                    try:
                        return int(value.strip().strip("\"'"))
                    except ValueError:
                        return None
    return None


def missing_cooldown(text):
    """One line per problem; empty when every updates entry waits DAYS days."""
    entries = update_entries(text)
    if not entries:
        return ["no entries found under `updates`"]
    problems = []
    for entry in entries:
        days = cooldown_days(entry)
        if days != DAYS:
            problems.append(f"{entry[0][1]}: cooldown default-days is {days}, wanted {DAYS}")
    return problems


GOOD = """
version: 2
updates:
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule:
      interval: "weekly"
    cooldown:
      default-days: 7
"""


class TestDependabotCooldown(unittest.TestCase):
    def test_every_update_waits_seven_days(self):
        self.assertTrue(DEPENDABOT.is_file(), ".github/dependabot.yml is missing")
        self.assertEqual(missing_cooldown(DEPENDABOT.read_text(encoding="utf-8")), [])

    def test_the_check_passes_a_good_file(self):
        self.assertEqual(missing_cooldown(GOOD), [])

    def test_the_check_sees_a_missing_cooldown(self):
        text = GOOD.replace("    cooldown:\n      default-days: 7\n", "")
        self.assertNotEqual(text, GOOD)
        self.assertEqual(len(missing_cooldown(text)), 1)

    def test_the_check_sees_a_shorter_cooldown(self):
        self.assertEqual(len(missing_cooldown(GOOD.replace("default-days: 7", "default-days: 3"))), 1)

    def test_the_check_sees_a_commented_out_cooldown(self):
        text = GOOD.replace("      default-days: 7", "      # default-days: 7")
        self.assertEqual(len(missing_cooldown(text)), 1)

    def test_one_entry_without_it_fails_beside_one_with_it(self):
        second = '  - package-ecosystem: "pip"\n    directory: "/"\n    schedule:\n      interval: "weekly"\n'
        self.assertEqual(len(missing_cooldown(GOOD + second)), 1)

    def test_another_entrys_cooldown_does_not_count(self):
        first = '  - package-ecosystem: "pip"\n    directory: "/"\n'
        text = GOOD.replace("updates:\n", "updates:\n" + first)
        problems = missing_cooldown(text)
        self.assertEqual(len(problems), 1)
        self.assertIn("pip", problems[0])

    def test_a_cooldown_outside_the_entry_does_not_count(self):
        text = GOOD.replace("    cooldown:\n      default-days: 7\n", "") + "cooldown:\n  default-days: 7\n"
        self.assertEqual(len(missing_cooldown(text)), 1)

    def test_no_updates_at_all_fails(self):
        self.assertEqual(len(missing_cooldown("version: 2\n")), 1)
        self.assertEqual(len(missing_cooldown("version: 2\nupdates: []\n")), 1)

    def test_an_inline_cooldown_is_not_trusted(self):
        text = GOOD.replace("    cooldown:\n      default-days: 7\n", "    cooldown: {default-days: 7}\n")
        self.assertEqual(len(missing_cooldown(text)), 1)


if __name__ == "__main__":
    unittest.main()
