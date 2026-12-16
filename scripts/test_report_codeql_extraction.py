import unittest
from report_codeql_extraction import expected_paths, extracted_paths


class ExtractionEvidenceTest(unittest.TestCase):
    def test_java_paths_include_test_and_candidate_variants(self):
        tracked = {"android/src/main/A.kt", "android/src/test/A.kt", "android/src/m160Voice/B.kt", "build.gradle.kts", "server/a.go"}
        self.assertEqual(expected_paths("java-kotlin", tracked), tracked - {"build.gradle.kts", "server/a.go"})

    def test_actions_paths_include_local_actions_only(self):
        tracked = {".github/workflows/ci.yml", ".github/actions/a/action.yaml", ".github/dependabot.yml", "config.yaml"}
        self.assertEqual(expected_paths("actions", tracked), {".github/workflows/ci.yml", ".github/actions/a/action.yaml"})

    def test_matching_entity_urls_and_coordinates(self):
        data = 'file:///work/repo/a.kt,\n"file:/work/repo/dir/b%20c.kt:1:1:1:1",\nfile:///work/repo/c.kt#L1,\n'
        self.assertEqual(extracted_paths(data, "/work/repo", {"a.kt", "dir/b c.kt", "c.kt", "d.kt"}), {"a.kt", "dir/b c.kt", "c.kt"})

    def test_external_relative_and_untracked_paths_are_not_evidence(self):
        data = 'file:///work/repo-other/a.kt,\nfile:///outside/a.kt,\nfile:///work/repo/../repo/a.kt,\nfile://remote/work/repo/a.kt,\na.kt,\nfile:///work/repo/untracked.kt,\n'
        self.assertEqual(extracted_paths(data, "/work/repo", {"a.kt"}), set())

    def test_only_first_column_is_entity_and_duplicates_do_not_inflate(self):
        data = 'file:///work/repo/a.go,\nfile:///work/repo/a.go,\ninvalid,file:///work/repo/b.go\n'
        self.assertEqual(extracted_paths(data, "/work/repo", {"a.go", "b.go"}), {"a.go"})

    def test_empty_output_is_not_coverage(self):
        self.assertEqual(extracted_paths("", "/work/repo", {"a.rs"}), set())


if __name__ == "__main__":
    unittest.main()
