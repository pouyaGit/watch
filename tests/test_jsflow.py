"""Offline fixtures for the bounded DOM-XSS source-to-sink tracer.

These are synthetic code snippets only.  They pin the method: a source and a
sink in the same file is not a flow, a sanitizer refutes the flow, and a
truncated asset is never reported as a complete analysis.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from bughunt import jsflow


def flows(code: str, **kwargs):
    return jsflow.analyze(code, **kwargs)


class DirectAndChainedFlowTests(unittest.TestCase):
    def test_direct_source_to_sink(self):
        result = flows("el.innerHTML = location.hash;")
        self.assertEqual(result["summary"]["validation"], "STATIC_TRACE")
        self.assertEqual(len(result["flows"]), 1)
        flow = result["flows"][0]
        self.assertEqual(flow["sink"], "innerHTML")
        self.assertEqual(flow["source"], "location.hash")
        self.assertTrue(flow["candidate"])
        self.assertEqual(flow["validation"], "STATIC_TRACE")
        self.assertEqual(flow["function"], "<top-level>")
        self.assertEqual(flow["sink_offset"]["line"], 1)

    def test_assigned_source_to_sink(self):
        result = flows("var q = location.search;\nel.innerHTML = q;")
        self.assertEqual(len(result["flows"]), 1)
        flow = result["flows"][0]
        self.assertEqual(flow["source"], "location.search")
        self.assertEqual(flow["sink_offset"]["line"], 2)
        self.assertEqual(len(flow["trace"]), 1)
        self.assertEqual(flow["trace"][0]["variable"], "q")

    def test_chained_assignment_trace(self):
        result = flows("var a = location.search;\nvar b = a;\nel.innerHTML = b;")
        self.assertEqual(len(result["flows"]), 1)
        variables = [hop["variable"] for hop in result["flows"][0]["trace"]]
        self.assertEqual(variables, ["a", "b"])

    def test_post_message_listener(self):
        code = ("window.addEventListener('message', function(e) {"
                " document.getElementById('x').innerHTML = e.data; });")
        result = flows(code)
        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["flows"][0]["source"], "postMessage")
        self.assertTrue(result["flows"][0]["candidate"])

    def test_eval_source(self):
        result = flows("eval(location.hash.slice(1));")
        self.assertEqual(result["flows"][0]["sink"], "eval")

    def test_message_listener_without_origin_check_is_open(self):
        code = ("window.addEventListener('message', function(e) {"
                " document.getElementById('x').innerHTML = e.data; });")
        flow = flows(code)["flows"][0]
        self.assertEqual(flow["origin_validation"], "none")
        self.assertTrue(flow["candidate"])

    def test_message_listener_with_strict_origin_check_narrows_control(self):
        code = ("window.addEventListener('message', function(e) {"
                " if (e.origin !== 'https://www.dell.com') return;"
                " document.getElementById('x').innerHTML = e.data; });")
        flow = flows(code)["flows"][0]
        self.assertEqual(flow["origin_validation"], "strict")
        self.assertFalse(flow["candidate"])

    def test_message_listener_with_suffix_origin_check_remains_a_candidate(self):
        code = ("window.addEventListener('message', function(e) {"
                " if (!e.origin.endsWith('.dell.com')) return;"
                " document.getElementById('x').innerHTML = e.data; });")
        flow = flows(code)["flows"][0]
        self.assertEqual(flow["origin_validation"], "suffix")
        self.assertTrue(flow["candidate"])


class RefutationTests(unittest.TestCase):
    def test_dompurify_refutes(self):
        result = flows("el.innerHTML = DOMPurify.sanitize(location.hash);")
        self.assertEqual(result["flows"][0]["validation"], "REFUTED")
        self.assertEqual(result["flows"][0]["sanitizer"]["sanitizer"], "DOMPurify.sanitize")
        self.assertFalse(result["flows"][0]["candidate"])

    def test_sanitizer_on_assignment_path_refutes(self):
        code = "var q = DOMPurify.sanitize(location.search); el.innerHTML = q;"
        result = flows(code)
        self.assertEqual(result["flows"][0]["validation"], "REFUTED")

    def test_angular_sanitized_binding_refutes(self):
        code = ("var q = location.search; "
                "ɵɵproperty('innerHTML', q, ɵɵsanitizeHtml);")
        result = flows(code)
        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["flows"][0]["validation"], "REFUTED")
        self.assertEqual(result["flows"][0]["sanitizer"]["sanitizer"],
                         "angular.ɵɵsanitizeHtml")

    def test_bypass_security_trust_is_not_a_sanitizer(self):
        code = ("var q = sanitizer.bypassSecurityTrustHtml(location.hash); "
                "el.innerHTML = q;")
        result = flows(code)
        self.assertEqual(result["flows"][0]["validation"], "STATIC_TRACE")
        self.assertTrue(result["flows"][0]["sanitizer"]["bypassed"])
        self.assertTrue(result["flows"][0]["candidate"])

    def test_escaped_ivy_property_with_nested_args_is_parsed(self):
        code = ('var q = location.search; '
                'e.\\u0275\\u0275property("innerHTML", '
                'e.\\u0275\\u0275pipeBind1(4, 1, q), '
                '\\u0275\\u0275sanitizeHtml);')
        result = flows(code)
        self.assertEqual(len(result["flows"]), 1)
        flow = result["flows"][0]
        self.assertEqual(flow["sink"], "angular.innerHTML")
        self.assertEqual(flow["validation"], "REFUTED")
        self.assertEqual(flow["sanitizer"]["sanitizer"], "angular.ɵɵsanitizeHtml")

    def test_unescaped_ivy_property_without_sanitizer_is_a_candidate(self):
        code = ('var q = location.search; '
                'e.\\u0275\\u0275property("innerHTML", q);')
        result = flows(code)
        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["flows"][0]["validation"], "STATIC_TRACE")
        self.assertTrue(result["flows"][0]["candidate"])

    def test_sanitized_binding_without_link_source_is_recorded(self):
        code = ('e.\\u0275\\u0275property("innerHTML", '
                't.snapshotAddressModel.whatsappPhoneNumberDataModel, '
                '\\u0275\\u0275sanitizeHtml);')
        result = flows(code)
        self.assertEqual(result["flows"], [])
        self.assertEqual(result["summary"]["sanitized_bindings"], 1)
        self.assertEqual(result["sink_locations"][0]["sanitizer"]["sanitizer"],
                         "angular.ɵɵsanitizeHtml")

    def test_static_string_assignment_is_not_a_flow(self):
        result = flows("var x = location.search; el.innerHTML = 'static';")
        self.assertEqual(result["flows"], [])
        self.assertEqual(result["summary"]["validation"], "NO_FLOW")

    def test_sink_text_inside_a_string_is_masked(self):
        result = flows("var s = 'el.innerHTML = location.hash';")
        self.assertEqual(result["flows"], [])
        self.assertEqual(result["sources_found"], 0)

    def test_source_and_unrelated_sink_is_not_a_flow(self):
        code = ("var s = location.hash; var n = 1; "
                "document.body.appendChild(document.createTextNode('x'));")
        result = flows(code)
        self.assertEqual(result["flows"], [])


class AssetValidityTests(unittest.TestCase):
    def test_html_is_not_javascript(self):
        result = flows("<!DOCTYPE html><html><body>Access Denied</body></html>",
                       content_type="text/html")
        self.assertFalse(result["is_javascript"])
        self.assertEqual(result["summary"]["validation"], "NOT_JAVASCRIPT")

    def test_javascript_content_type_accepts_unusual_body(self):
        result = flows("var a = location.hash;", content_type="text/javascript")
        self.assertTrue(result["is_javascript"])

    def test_html_shape_overrides_a_javascript_content_type(self):
        # Five cached Dell "*.js" assets were actually Sign In HTML.  A caller
        # label must not turn one into JavaScript.
        html = ("<!DOCTYPE html><html><head><title>Sign In | Dell US</title>"
                "<meta name=\"di-dwa\" content=\"x\"></head><body>Sign In</body></html>")
        result = flows(html, content_type="text/javascript")
        self.assertFalse(result["is_javascript"])
        self.assertIn("HTML", result["javascript_reason"])

    def test_truncated_asset_is_labelled_and_not_a_candidate(self):
        result = flows("el.innerHTML = location.hash;", analysis_complete=False)
        self.assertFalse(result["analysis_complete"])
        self.assertEqual(result["summary"]["validation"], "STATIC_TRACE_PARTIAL")
        self.assertFalse(result["flows"][0]["candidate"])


class CspTests(unittest.TestCase):
    def test_csp_flags(self):
        flags = jsflow.csp_flags(
            "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic' "
            "https://cdn.example; require-trusted-types-for 'script'")
        self.assertTrue(flags["present"])
        self.assertTrue(flags["nonce"])
        self.assertTrue(flags["strict_dynamic"])
        self.assertFalse(flags["unsafe_inline"])
        self.assertTrue(flags["require_trusted_types"])


class ArtifactReaderTests(unittest.TestCase):
    def test_reads_intel_response_body_json(self):
        body = "el.innerHTML = location.hash;"
        artifact = (f"OBSERVATION_ROLE: discovery\nTASK_ID: T-1\n"
                    "GET https://www.dell.com/app.js\nSTATUS: 200\n"
                    "HEADERS: {\"Content-Type\": \"text/javascript\"}\n"
                    f"RESPONSE_BODY_JSON: {json.dumps(body)}\n"
                    "BODY_COMPLETE: true\n")
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "a.txt"
            path.write_text(artifact)
            text, meta = jsflow.text_from_artifact(str(path))
        self.assertEqual(text, body)
        self.assertEqual(meta["content_type"], "text/javascript")
        self.assertTrue(meta["analysis_complete"])
        self.assertEqual(meta["url"], "https://www.dell.com/app.js")


class CrossFunctionFlowTests(unittest.TestCase):
    """jsflow-v2: parameters, returns, receivers, properties, destructuring."""

    def test_function_parameter_reaches_sink_through_call_site(self):
        code = "function render(x){ el.innerHTML = x; } render(location.hash);"
        result = flows(code)
        self.assertEqual(len(result["flows"]), 1)
        flow = result["flows"][0]
        self.assertEqual(flow["source"], "location.hash")
        self.assertEqual(flow["function"], "render")
        self.assertTrue(flow["candidate"])
        self.assertTrue(any(hop.get("mechanism") == "param"
                            for hop in flow["trace"]))
        self.assertEqual(result["summary"]["cross_function"], 1)

    def test_minified_parameter_is_traced_not_fabricated(self):
        # Regression: the v1 greedy RHS capture swallowed the closing brace of
        # the minified function and emitted a candidate with an EMPTY trace.
        # v2 bounds the value at the brace and resolves the parameter through
        # its call site, so the flow has a real trace or does not exist.
        code = "function e(t){s.innerHTML=t}e(location.hash);"
        result = flows(code)
        self.assertEqual(len(result["flows"]), 1)
        self.assertTrue(result["flows"][0]["trace"])
        self.assertEqual(result["flows"][0]["source"], "location.hash")

    def test_unrelated_statement_after_minified_function_is_not_swallowed(self):
        # The bounded RHS must stop at the function boundary: the next
        # statement's source must not be welded onto this sink.
        code = "s.innerHTML=x;var q=location.hash;function z(){}"
        self.assertEqual(flows(code)["flows"], [])

    def test_return_value_traced_to_sink(self):
        result = flows("function f(){ return location.search; } el.innerHTML = f();")
        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["flows"][0]["source"], "location.search")
        self.assertTrue(result["flows"][0]["candidate"])
        self.assertEqual(result["summary"]["cross_function"], 1)

    def test_nested_call_chain_resolved(self):
        code = ("function read(){ return location.hash; } "
                "function use(v){ return v; } "
                "el.innerHTML = use(read());")
        result = flows(code)
        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["flows"][0]["source"], "location.hash")

    def test_object_property_write_is_indexed(self):
        code = "var o = {}; o.html = location.search; el.innerHTML = o.html;"
        result = flows(code)
        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["flows"][0]["source"], "location.search")

    def test_property_write_read_back_through_an_alias(self):
        code = ("var o = {}; o.html = location.search; var p = o.html; "
                "el.innerHTML = p;")
        result = flows(code)
        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["flows"][0]["source"], "location.search")

    def test_destructured_location_search_is_a_source(self):
        result = flows("var { search } = location; el.innerHTML = search;")
        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["flows"][0]["source"], "location.search")

    def test_renamed_destructuring_keeps_the_real_source(self):
        result = flows("var { search: q } = location; el.innerHTML = q;")
        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["flows"][0]["source"], "location.search")

    def test_minified_comma_declarators_are_all_indexed(self):
        result = flows("var e=location.search,t=e;s.innerHTML=t;")
        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["flows"][0]["source"], "location.search")
        self.assertEqual(len(result["flows"][0]["trace"]), 2)

    def test_promise_then_callback_parameter_is_bound(self):
        code = "Promise.resolve(location.hash).then(function(v){ el.innerHTML = v; });"
        result = flows(code)
        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["flows"][0]["source"], "location.hash")
        self.assertTrue(result["flows"][0]["candidate"])

    def test_promise_then_arrow_callback_parameter_is_bound(self):
        code = "Promise.resolve(location.hash).then(v => { el.innerHTML = v; });"
        result = flows(code)
        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["flows"][0]["source"], "location.hash")

    def test_untainted_receiver_parameter_is_not_a_flow(self):
        code = "fetch(url).then(function(t){ el.innerHTML = t; });"
        result = flows(code)
        self.assertEqual(result["flows"], [])

    def test_fetch_argument_taints_both_then_callbacks(self):
        code = ("fetch(location.hash).then(function(r){return r.text()})"
                ".then(function(t){el.innerHTML=t});")
        result = flows(code)
        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["flows"][0]["source"], "location.hash")


class AngularAttributeSinkTests(unittest.TestCase):
    def test_sanitized_angular_attribute_refutes(self):
        code = ('var q = location.search; '
                'e.\\u0275\\u0275attribute("href", q, \\u0275\\u0275sanitizeUrl);')
        result = flows(code)
        self.assertEqual(len(result["flows"]), 1)
        self.assertEqual(result["flows"][0]["sink"], "angular.attribute")
        self.assertEqual(result["flows"][0]["validation"], "REFUTED")
        self.assertEqual(result["flows"][0]["sanitizer"]["sanitizer"],
                         "angular.ɵɵsanitizeUrl")
        self.assertFalse(result["flows"][0]["candidate"])

    def test_unsanitized_angular_url_attribute_is_a_candidate(self):
        code = ('var q = location.search; '
                'e.\\u0275\\u0275attribute("href", q);')
        result = flows(code)
        self.assertEqual(len(result["flows"]), 1)
        self.assertTrue(result["flows"][0]["candidate"])
        self.assertEqual(result["flows"][0]["sink_kind"], "attribute")

    def test_irrelevant_attribute_name_is_not_a_sink(self):
        code = ('var q = location.search; '
                'e.\\u0275\\u0275attribute("title", q);')
        result = flows(code)
        self.assertEqual(result["flows"], [])


class LimitFlagTests(unittest.TestCase):
    def test_module_boundaries_are_flagged_not_followed(self):
        code = "import('./mod.js').then(function(m){ m.render(location.hash); });"
        result = flows(code)
        self.assertGreater(result["summary"]["module_boundaries"], 0)
        self.assertEqual(result["flows"], [])

    def test_webpack_boundary_is_flagged(self):
        code = 'var __webpack_modules__={"1":(m)=>{}};__webpack_require__(1);'
        result = flows(code)
        self.assertGreater(result["summary"]["module_boundaries"], 0)


if __name__ == "__main__":
    unittest.main()
