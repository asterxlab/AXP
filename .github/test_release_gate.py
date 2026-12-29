import unittest

from release_gate import required_steps, verify


class ReleaseGateTest(unittest.TestCase):
    def setUp(self):
        self.run_data = dict(id=42, head_sha="abc", head_branch="main",
                             event="push", conclusion="success")
        self.jobs = [
            dict(name=name, conclusion="success",
                 steps=[dict(name=s, conclusion="success") for s in steps])
            for name, steps in required_steps().items()
        ]

    def test_complete(self):
        self.assertEqual(len(self.jobs), 15)
        self.assertEqual(verify(self.run_data, "abc", self.jobs, []), 42)

    def test_wrong_build(self):
        for field, value in [("head_sha", "def"), ("event", "pull_request"),
                             ("head_branch", "dev"), ("conclusion", "failure")]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify({**self.run_data, field: value}, "abc", self.jobs, [])

    def test_missing_job(self):
        with self.assertRaises(ValueError):
            verify(self.run_data, "abc", self.jobs[:-1], [])

    def test_skipped_job_or_step(self):
        for item in (self.jobs[0]["steps"][0], self.jobs[1]):
            item["conclusion"] = "skipped"
            with self.assertRaises(ValueError):
                verify(self.run_data, "abc", self.jobs, [])
            item["conclusion"] = "success"

    def test_requires_protocol_compatibility_on_every_native_runner(self):
        for job in self.jobs:
            if not job["name"].startswith("AXP / "):
                continue
            with self.subTest(runner=job["name"]):
                steps = [s for s in job["steps"] if s["name"] != "Verify AXP-IP version negotiation"]
                jobs = [dict(j, steps=steps) if j is job else j for j in self.jobs]
                with self.assertRaises(ValueError):
                    verify(self.run_data, "abc", jobs, [])

    def test_requires_byte_comparison_on_every_native_runner(self):
        for runner in ("ubuntu-24.04", "ubuntu-24.04-arm", "windows-2025"):
            name = f"AXP reproducibility / {runner}"
            with self.subTest(runner=runner), self.assertRaises(ValueError):
                jobs = [dict(job, steps=[]) if job["name"] == name else job for job in self.jobs]
                verify(self.run_data, "abc", jobs, [])

    def test_requires_cross_implementation_checks_on_every_native_runner(self):
        for runner in ("ubuntu-24.04", "ubuntu-24.04-arm", "windows-2025"):
            job = next(job for job in self.jobs if job["name"] == f"AXP / {runner}")
            for name in (
                "Verify handoff between Rust and Python",
                "Verify AXP-IP settings between Rust and Python",
                "Verify AXP-IP DATAGRAMs between Rust and quic-go",
            ):
                with self.subTest(runner=runner, step=name):
                    step = next(step for step in job["steps"] if step["name"] == name)
                    step["conclusion"] = "skipped"
                    with self.assertRaises(ValueError):
                        verify(self.run_data, "abc", self.jobs, [])
                    step["conclusion"] = "success"

    def test_blocker(self):
        issues = [dict(number=1, labels=[dict(name="bug")])]
        self.assertEqual(verify(self.run_data, "abc", self.jobs, issues), 42)
        for label in ("release-blocker", "severity:critical", "Critical", "P0"):
            with self.subTest(label=label), self.assertRaises(ValueError):
                verify(self.run_data, "abc", self.jobs,
                       issues + [dict(number=2, labels=[dict(name=label)])])
