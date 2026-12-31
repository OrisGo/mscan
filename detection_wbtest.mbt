///|
fn evidence_fixture() -> ScanResult {
  {
    target: "localhost",
    address: "127.0.0.1",
    port: 80,
    state: Open,
    elapsed_ms: 0,
    error: None,
    probe_error: None,
    attempts: 1,
    detection: None,
    service: Some({ ..service("http"), server: Some("nginx/fixture"), }),
  }
}

///|
async test "versioned rules match only real service evidence" {
  let source =
    #|{"version":1,"rules":[{"id":"nginx","name":"nginx server","field":"server","contains":"NGINX"}]}
  let rules = RuleSet::parse(source)
  let report = detect(evidence_fixture(), [rules])
  assert_eq(report.findings.length(), 1)
  assert_eq(report.findings[0].evidence, "nginx/fixture")
  assert_eq(report.findings[0].id, "nginx")
  assert_eq(report.errors.length(), 0)
  assert_eq(
    detect({ ..evidence_fixture(), service: None, }, [rules]).findings.length(),
    0,
  )
}

///|
test "invalid schemas, duplicate keys and rule fields are rejected" {
  let invalid_field =
    #|{"version":1,"rules":[{"id":"x","name":"x","field":"url","contains":"x"}]}
  let empty_needle =
    #|{"version":1,"rules":[{"id":"x","name":"x","field":"server","contains":""}]}
  for
    source in [
      "{}", "{\"version\":2,\"rules\":[]}", "{\"version\":1,\"version\":1,\"rules\":[]}",
      invalid_field, empty_needle,
    ] {
    try RuleSet::parse(source) catch {
      InputError(_) => ()
    } noraise {
      _ => fail("expected invalid rule schema")
    }
  }
}

///|
priv enum TestDetector {
  Slow
  Broken
  Flood
}

///|
impl Detector for TestDetector with fn id(_) {
  "fixture"
}

///|
impl Detector for TestDetector with fn inspect(self, _) {
  match self {
    Slow => {
      @async.sleep(10000)
      []
    }
    Broken => raise Failure("fixture error")
    Flood =>
      [
        for _ in 0..<40 => {
          { id: "fixture", name: "fixture", evidence: "fixture", }
        }
      ]
  }
}

///|
async test "rule matching reuses lowered evidence across fields" {
  let source =
    #|{"version":1,"rules":[{"id":"server","name":"server","field":"server","contains":"nginx"},{"id":"status","name":"status","field":"http_status","contains":"200"},{"id":"missing","name":"missing","field":"title","contains":"x"}]}
  let result = {
    ..evidence_fixture(),
    service: Some({
      ..service("http"),
      server: Some("NGINX"),
      http_status: Some(200),
    }),
  }
  let report = detect(result, [RuleSet::parse(source)])
  assert_eq(report.errors, [])
  assert_eq(report.findings.map(f => f.id), ["server", "status"])
}

///|
async test "detector deadlines, failures and findings are isolated" {
  let report = detect(
    evidence_fixture(),
    [TestDetector::Slow, TestDetector::Broken, TestDetector::Flood],
    timeout_ms=5,
    max_findings=2,
  )
  assert_eq(report.errors.length(), 2)
  assert_eq(report.findings.length(), 2)
  assert_true(report.truncated)
  assert_eq(evidence_fixture().with_detection(report).state, Open)
}
