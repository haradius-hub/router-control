from datetime import date
import unittest
from lib.easter_eggs import easter_sunday, observances, render_message

class EasterEggCalendarTests(unittest.TestCase):
    def test_towel_day_is_may_25(self):
        item = observances(2027)[date(2027, 5, 25)]
        self.assertEqual(item[0], "Ručníkový den")
        self.assertIn("DON'T PANIC", item[1])

    def test_christmas_second_holiday(self):
        message = render_message(date(2026, 12, 26))
        self.assertIn("2. svátek vánoční", message)
        self.assertIn("Krásný druhý svátek vánoční", message)

    def test_christmas_period_continues_after_public_holidays(self):
        self.assertIn("Vánoční období ještě pokračuje", render_message(date(2026, 12, 27)))
        self.assertIn("Vánoční období ještě pokračuje", render_message(date(2027, 1, 6)))

    def test_easter_dates_are_calculated(self):
        self.assertEqual(easter_sunday(2027), date(2027, 3, 28))
        calendar = observances(2027)
        self.assertEqual(calendar[date(2027, 3, 26)][0], "Velký pátek")
        self.assertEqual(calendar[date(2027, 3, 29)][0], "Velikonoční pondělí")

    def test_next_observance_is_shown(self):
        message = render_message(date(2027, 5, 24))
        self.assertIn("25. 05. – Ručníkový den", message)

    def test_april_fools_is_harmless(self):
        message = render_message(date(2027, 4, 1))
        self.assertIn("Apríl", message)
        self.assertIn("Apríl!", message)
        self.assertIn("Nemění síť", message)

if __name__ == "__main__":
    unittest.main()
