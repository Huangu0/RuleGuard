import assert from 'node:assert/strict';
import {
  applyStructuredPatch,
  compileStructuredPatchToModifyConf,
  parseRuleOptions,
  parseStructuredRule,
  serializeStructuredRule,
  summarizeStructuredPatch,
  tokenizeRuleHeader,
} from '../../src/lib/suricataParser.ts';
import { applyOverridesToRule, parseSuricataRuleLine, suricataAdapter } from '../../server/engine/suricata.ts';
import type { RuleItem, RuleOverride, StructuredRuleHeader, StructuredRuleOption, StructuredRulePatch } from '../../src/types/ruleguard.ts';

export interface FormalParserReport {
  suite: 'suricata_parser_formal';
  cases_checked: number;
  invariants_verified: string[];
  passed: boolean;
  details: Record<string, number>;
}

const ACTIONS = ['alert', 'drop', 'pass', 'reject'];
const PROTOCOLS = ['http', 'tcp', 'dns', 'tls', 'quic'];
const SRC_IPS = ['$HOME_NET', '[!10.0.0.0/8, $EXTERNAL_NET]', 'any'];
const PORTS = ['any', '443', '[80,443,8080:8090]'];
const DIRECTIONS: Array<'->' | '<>'> = ['->', '<>'];
const DST_IPS = ['$EXTERNAL_NET', '[192.168.1.0/24,!192.168.1.5]', 'any'];

export async function runFormalParserVerification(): Promise<FormalParserReport> {
  let casesChecked = 0;
  let roundTripCount = 0;
  let patchIsolationCount = 0;
  let validationSoundnessCount = 0;
  let modifyConfCount = 0;

  // INV-P1: Bounded Exhaustive Combinatorial Round-Trip over header fields, quoted escapes & flag options
  let sidSeq = 9100000;
  for (const action of ACTIONS) {
    for (const protocol of PROTOCOLS) {
      for (const srcIp of SRC_IPS) {
        for (const srcPort of PORTS) {
          for (const direction of DIRECTIONS) {
            for (const dstIp of DST_IPS) {
              sidSeq++;
              const header: StructuredRuleHeader = {
                action,
                protocol,
                srcIp,
                srcPort,
                direction,
                dstIp,
                dstPort: srcPort === '443' ? '[443,8443]' : 'any',
              };
              const options: StructuredRuleOption[] = [
                { key: 'msg', value: `"RuleGuard Test; proto:${protocol} \\"escaped\\""`, isFlag: false },
                { key: 'flow', value: 'established,to_server', isFlag: false },
                { key: 'http.uri', value: '', isFlag: true },
                { key: 'content', value: '"/admin;v=1"', isFlag: false },
                { key: 'nocase', value: '', isFlag: true },
                { key: 'content', value: '"cmd=whoami:test"', isFlag: false },
                { key: 'fast_pattern', value: '', isFlag: true },
                { key: 'classtype', value: 'attempted-admin', isFlag: false },
                { key: 'sid', value: String(sidSeq), isFlag: false },
                { key: 'rev', value: '1', isFlag: false },
              ];

              const commented = sidSeq % 7 === 0;
              const serialized = serializeStructuredRule(header, options, commented);
              const parsed = parseStructuredRule(serialized);
              assert.ok(parsed, `INV-P1 failed: could not parse ${serialized}`);
              assert.equal(parsed.commented, commented);
              assert.deepEqual(parsed.header, header);
              assert.equal(parsed.options.length, options.length);
              for (let i = 0; i < options.length; i++) {
                assert.equal(parsed.options[i].key, options[i].key);
                assert.equal(parsed.options[i].isFlag, options[i].isFlag);
                assert.equal(parsed.options[i].value, options[i].value);
              }
              roundTripCount++;
              casesChecked++;

              // Validate non-commented rules through server AST validator too
              if (!commented) {
                const lineCheck = parseSuricataRuleLine(serialized, 1);
                const errs = lineCheck.issues.filter((i) => i.severity === 'error');
                assert.equal(errs.length, 0, `INV-P3 unexpected AST error: ${JSON.stringify(errs)}`);
                validationSoundnessCount++;
              }
            }
          }
        }
      }
    }
  }

  // INV-P2: Occurrence-Anchored Patch Isolation on repeated keywords + add/delete/move ordering
  const multiContentRule =
    'alert http $EXTERNAL_NET any -> $HOME_NET [80,443] (msg:"Multi Content Test"; flow:established,to_server; http.uri; content:"/api/v1"; nocase; content:"admin"; fast_pattern; content:"debug=1"; sid:9200001; rev:1;)';

  for (let occ = 0; occ < 3; occ++) {
    const patch: StructuredRulePatch = {
      header: { action: 'drop', dstPort: '[80,443,8443]' },
      options: [
        { op: 'update', key: 'content', occurrence: occ, value: `"patched_${occ}"`, isFlag: false },
        { op: 'add', key: 'threshold', value: 'type limit, track by_src, count 5, seconds 60', isFlag: false },
      ],
    };
    const patched = applyStructuredPatch(multiContentRule, patch);
    const reParsed = parseStructuredRule(patched);
    assert.ok(reParsed, 'INV-P2 patched rule must remain parseable');
    assert.equal(reParsed.header.action, 'drop');
    assert.equal(reParsed.header.dstPort, '[80,443,8443]');

    const contents = reParsed.options.filter((o) => o.key === 'content');
    assert.equal(contents.length, 3, 'INV-P2 must preserve sibling content clauses');
    assert.equal(contents[occ].value, `"patched_${occ}"`);

    const expectedUnchanged = ['"/api/v1"', '"admin"', '"debug=1"'];
    for (let j = 0; j < 3; j++) {
      if (j !== occ) {
        assert.equal(contents[j].value, expectedUnchanged[j], `INV-P2 sibling occurrence ${j} mutated unexpectedly`);
      }
    }

    // threshold must be inserted before sid by default
    const thresholdIdx = reParsed.options.findIndex((o) => o.key === 'threshold');
    const sidIdx = reParsed.options.findIndex((o) => o.key === 'sid');
    assert.ok(thresholdIdx !== -1 && thresholdIdx < sidIdx, 'INV-P2 threshold inserted before sid');

    // INV-P4: modify.conf synthesis and human summary non-empty
    const modifyLines = compileStructuredPatchToModifyConf('9200001', patch, 'pstack formal check');
    assert.ok(modifyLines.length >= 3, 'INV-P4 expected header + 2 option modify.conf lines');
    assert.ok(summarizeStructuredPatch(patch).length > 0);
    modifyConfCount++;
    patchIsolationCount++;
    casesChecked++;
  }

  // Test simultaneous delete of occurrence 1 + update of occurrence 2 on same keyword (anchor stability!)
  const anchorPatch: StructuredRulePatch = {
    options: [
      { op: 'delete', key: 'content', occurrence: 1 },
      { op: 'update', key: 'content', occurrence: 2, value: '"kept_third"' },
    ],
  };
  const anchorResult = parseStructuredRule(applyStructuredPatch(multiContentRule, anchorPatch));
  assert.ok(anchorResult);
  const remainingContents = anchorResult.options.filter((o) => o.key === 'content').map((o) => o.value);
  assert.deepEqual(
    remainingContents,
    ['"/api/v1"', '"kept_third"'],
    'INV-P2 multi-op anchor metadata must prevent index shift bugs'
  );
  patchIsolationCount++;
  casesChecked++;

  // INV-P3: Negative Property Space (malformed rules MUST be rejected, never accepted silently)
  const malformedInputs = [
    'alert tcp any any -> any 80', // missing parens
    'alert tcp any -> any 80 (msg:"bad"; sid:1;)', // 6 header tokens
    'allow tcp any any -> any 80 (msg:"bad action"; sid:1;)', // invalid action
    'alert fakepkg any any -> any 80 (msg:"bad proto"; sid:1;)', // invalid protocol
    'alert tcp any any => any 80 (msg:"bad dir"; sid:1;)', // invalid direction
    'alert tcp any any -> any 70000 (msg:"bad port"; sid:1;)', // out-of-range port
    'alert tcp any any -> any 80 (msg:"unclosed; sid:1;)', // unclosed quote
    'alert tcp any any -> any 80 (msg:"no semi"; sid:1)', // missing semicolon
    'alert tcp any any -> any 80 (content:"abc"; sid:1;)', // missing msg
    'alert tcp any any -> any 80 (msg:"no sid"; rev:1;)', // missing sid
    'alert tcp any any -> any 80 (msg:"zero sid"; sid:0;)', // zero sid
    'alert tcp any any -> any 80 (msg:"bad pcre"; pcre:"not-slash"; sid:1;)', // invalid pcre
  ];

  for (const bad of malformedInputs) {
    const rep = suricataAdapter.validateRuleText(bad, new Map(), new Map());
    assert.equal(rep.valid, false, `INV-P3 malformed rule was falsely accepted: ${bad}`);
    validationSoundnessCount++;
    casesChecked++;
  }

  // Verify duplicate SID rejection inside payload + open-source collision detection
  const dupPayload =
    'alert tcp any any -> any 80 (msg:"A"; sid:9900001; rev:1;)\nalert tcp any any -> any 443 (msg:"B"; sid:9900001; rev:1;)';
  const dupRep = suricataAdapter.validateRuleText(dupPayload, new Map([[2001001, 'ET Open']]), new Map());
  assert.equal(dupRep.valid, false);
  assert.ok(dupRep.conflicts.some((c) => c.kind === 'duplicate_custom_sid'));

  const collideRep = suricataAdapter.validateRuleText(
    'alert tcp any any -> any 80 (msg:"Collide"; sid:2001001; rev:1;)',
    new Map([[2001001, 'ET Open']]),
    new Map()
  );
  assert.equal(collideRep.valid, false);
  assert.ok(collideRep.conflicts.some((c) => c.kind === 'source_sid_collision'));
  validationSoundnessCount += 2;
  casesChecked += 2;

  // Also test applyOverridesToRule composition with disable + modify_structured
  const sampleItem: RuleItem = {
    id: 'r1',
    engine_type: 'suricata',
    source_id: 'src_et_open',
    sid: 2010935,
    rev: 3,
    action: 'alert',
    protocol: 'http',
    classtype: 'attempted-admin',
    category: 'emerging-scan',
    msg: 'Test Rule',
    raw_rule: multiContentRule,
    default_enabled: true,
    updated_at: new Date().toISOString(),
  };
  const ovModify: RuleOverride = {
    id: 'ov1',
    engine_type: 'suricata',
    group_id: null,
    match_type: 'sid',
    match_value: '2010935',
    action_type: 'modify_structured',
    target_value: JSON.stringify({ header: { action: 'drop' }, options: [{ op: 'add', key: 'priority', value: '1' }] }),
    reason: 'formal override check',
    enabled: true,
    created_by: 'pstack-formal',
    created_at: new Date().toISOString(),
  };
  const applied = applyOverridesToRule(sampleItem, [ovModify]);
  assert.equal(applied.enabled, true);
  assert.equal(applied.action, 'drop');
  assert.ok(applied.effectiveRule.includes('priority:1;'));
  casesChecked++;

  // Header tokenizer & option parser edge cases
  assert.equal(tokenizeRuleHeader('alert http [!10.0.0.0/8, $HOME_NET] [80, 443] -> $EXTERNAL_NET any').length, 7);
  assert.equal(parseRuleOptions('msg:"a;b:c"; fast_pattern; sid:1;').length, 3);
  casesChecked += 2;

  return {
    suite: 'suricata_parser_formal',
    cases_checked: casesChecked,
    invariants_verified: [
      'INV-P1: Lossless Header + Option Round-Trip Serialization',
      'INV-P2: Occurrence-Anchored Structured Patch Isolation',
      'INV-P3: Single-File AST Validator Soundness & Collision Rejection',
      'INV-P4: suricata-update modify.conf Synthesis Consistency',
    ],
    passed: true,
    details: {
      round_trip_cases: roundTripCount,
      patch_isolation_cases: patchIsolationCount,
      validation_soundness_cases: validationSoundnessCount,
      modify_conf_cases: modifyConfCount,
    },
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runFormalParserVerification().then((res) => {
    console.log(JSON.stringify(res, null, 2));
  });
}
