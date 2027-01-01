from unittest import TestCase

from django.test import SimpleTestCase

from apps.tests.sharding import select_shard


class ShardingTests(TestCase):
    @staticmethod
    def suite():
        def cases(name, base, count):
            methods = {f"test_{n}": lambda self: None for n in range(count)}
            case = type(name, (base,), methods)
            return [case(method) for method in methods]

        return [
            *cases("DjangoOne", SimpleTestCase, 5),
            *cases("LargePlain", TestCase, 40),
            *cases("DjangoTwo", SimpleTestCase, 3),
        ]

    def test_every_test_runs_in_exactly_one_shard(self):
        tests = self.suite()
        for total in (1, 2, 4, 7):
            with self.subTest(total=total):
                selected = [
                    test.id()
                    for index in range(1, total + 1)
                    for test in select_shard(tests, index, total)
                ]
                self.assertCountEqual(selected, [test.id() for test in tests])

    def test_plain_classes_are_spread_and_django_classes_stay_whole(self):
        shards = [select_shard(self.suite(), index, 4) for index in (1, 2, 3, 4)]
        for shard in shards:
            names = [type(test).__name__ for test in shard]
            self.assertGreater(names.count("LargePlain"), 0)
            self.assertIn(names.count("DjangoOne"), (0, 5))
            self.assertIn(names.count("DjangoTwo"), (0, 3))

    def test_adding_a_test_does_not_move_the_others(self):
        tests = self.suite()
        before = select_shard(tests[1:], 1, 4)
        after = select_shard(tests, 1, 4)
        self.assertEqual([test for test in after if test is not tests[0]], before)

    def test_a_shard_that_does_not_exist_is_an_error(self):
        for index in (0, 5):
            with self.subTest(index=index), self.assertRaises(ValueError):
                select_shard(self.suite(), index, 4)
