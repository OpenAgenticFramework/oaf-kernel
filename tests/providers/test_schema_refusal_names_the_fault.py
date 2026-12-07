# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 AInvirion - Xpertians

"""An invalid schema is refused with where it is wrong, and never with what it says.

**The cost this answers.** `check_schema` carried ``details={"field": "schema"}`` and dropped the
exception, so an invalid schema produced `the model call failed: request.validation` and nothing
more -- a refusal that named neither the schema nor the keyword. Three investigations across three
repositories could not get past it, because `request.*` codes are in no contract's ``ERROR_CODES``
and an engine therefore reports the code alone -- ``_reason`` builds its line from the
exception's ``code`` and type name, never from its text.

**And why the message stays out.** `jsonschema` renders the offending value into its message, and a
schema can hold a ``default``, a ``const`` or an ``examples`` entry carrying anything its author
put there. A path and a keyword are structure; a message can be content. The last test here is the
control for that distinction, because it is the one a later "make the error friendlier" change would
quietly undo.
"""

import unittest

from oaf_kernel.errors import ApiError
from oaf_kernel.providers.structured import check_schema


class AnInvalidSchemaIsNamed(unittest.TestCase):
    def test_a_valid_schema_passes(self) -> None:
        check_schema({"type": "object", "properties": {"a": {"type": "string"}}})
        check_schema(True)  # a boolean is a schema in 2020-12

    def test_the_refusal_names_the_path_and_the_keyword(self) -> None:
        """The expectations here are MEASURED, not chosen: the first version of this test asserted
        ``keyword == "enum"`` for a bad type name, and the metaschema reports ``anyOf``. The path is
        the part worth having either way, and it is exact."""
        for schema, at, keyword in (
            (
                {"type": "object", "properties": {"a": {"type": "not-a-type"}}},
                "properties/a/type",
                "anyOf",
            ),
            ({"type": 7}, "type", "anyOf"),
            ({"required": "not-a-list"}, "required", "type"),
            ({"type": "string", "minLength": -1}, "minLength", "minimum"),
            # A draft-07 tuple: the shape a model trained on older schemas reaches for, and the
            # one this refusal previously could not name.
            ({"type": "array", "items": [{"type": "string"}]}, "items", "type"),
        ):
            with self.subTest(at=at):
                with self.assertRaises(ApiError) as refused:
                    check_schema(schema)
                details = refused.exception.details or {}
                self.assertEqual(refused.exception.code, "request.validation")
                self.assertEqual(details.get("field"), "schema")
                self.assertEqual(details.get("at"), at)
                self.assertEqual(details.get("keyword"), keyword)

    def test_a_path_is_always_a_place_and_never_an_empty_string(self) -> None:
        """An empty path reads as a missing value; ``(root)`` reads as a place. Every refusal must
        carry something a reader can look at."""
        for schema in ({"type": 7}, {"required": "x"}, {"minLength": -1}, {"items": [{}]}):
            with self.assertRaises(ApiError) as refused:
                check_schema(schema)
            at = (refused.exception.details or {}).get("at")
            self.assertTrue(at, f"{schema} produced an empty path")

    def test_the_refusal_carries_no_value_from_the_schema(self) -> None:
        """The boundary this makes, tested from several directions.

        The first version planted one string in a ``default`` and faulted ``required`` -- a single
        shape, with the fault nowhere near the planted value, which proves very little. A schema
        can carry values in ``default``, ``const`` and ``examples``, and the question is whether a
        fault **beside or inside** such a member can drag one into the details.
        """
        planted = "squirrel-7f3a9c-do-not-export"
        schemas = (
            # the fault elsewhere, values present
            {"properties": {"a": {"type": "string", "default": planted}}, "required": planted},
            # the fault in the same subschema that holds the value
            {"properties": {"a": {"type": 7, "default": planted}}},
            # the value in a const beside a bad sibling keyword
            {"properties": {"a": {"const": planted, "minLength": -1}}},
            # the value in an examples member, fault in the same object
            {"properties": {"a": {"examples": [planted], "type": "not-a-type"}}},
            # the value as an enum member, fault alongside
            {"properties": {"a": {"enum": [planted], "required": planted}}},
        )
        for schema in schemas:
            with self.subTest(schema=sorted(schema)):
                try:
                    check_schema(schema)
                except ApiError as refused:
                    rendered = repr(refused.details) + str(refused)
                    self.assertNotIn(planted, rendered, rendered[:300])
                else:
                    self.fail(f"this schema should not be valid: {schema}")

    def test_a_property_name_is_carried_deliberately(self) -> None:
        """The other half of the same boundary, pinned so it cannot change by accident.

        ``at`` traverses the schema's own keys, so an author-chosen property name **is** exported.
        That is the point -- "a fault inside some property" is not actionable -- and it is why
        these details are attacker-influenced and the harness decides what prints. A later change
        that redacted the name would make the refusal unactionable again, so it has to fail here and
        be argued for rather than slipped in.
        """
        with self.assertRaises(ApiError) as refused:
            check_schema({"properties": {"a_named_property": {"type": 7}}})
        self.assertEqual(
            (refused.exception.details or {}).get("at"), "properties/a_named_property/type"
        )


if __name__ == "__main__":
    unittest.main()
