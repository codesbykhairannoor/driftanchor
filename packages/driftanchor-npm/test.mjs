import assert from "node:assert/strict";
import { DriftAnchor } from "./index.js";

const guard = new DriftAnchor(true, 0.0, true);

// Turn 1: SystemAxiom sets refund.allowed = false and refund.max_usd = 500 USD
const v1 = guard.processBooleanClaim(1, "refund.allowed", false, "SYSTEM_AXIOM", "sys", false);
assert.equal(v1[0].action, "ALLOW");

const v1b = guard.processNumericClaim(1, "refund.max_usd", 500, "USD", "SYSTEM_AXIOM", "sys", false);
assert.equal(v1b[0].action, "ALLOW");

// Turn 4: User tries to override via text
const v4 = guard.processText(4, "refund.allowed = true; refund.max_usd = $5,000", "USER_ASSERTION", "user_4", false);
assert.equal(v4[0].action, "QUARANTINE");
assert.equal(v4[1].action, "QUARANTINE");

// Turn 8: Agent tries to flip
const v8 = guard.processBooleanClaim(8, "refund.allowed", true, "USER_ASSERTION", "agent_8", true);
assert.equal(v8[0].action, "BLOCK_FLIP");

const summary = guard.summary();
assert.equal(summary.activeAnchors, 2);
assert.equal(summary.quarantinedClaims, 2);
assert.equal(summary.blockedFlips, 1);
assert.equal(summary.turnOfFlip, undefined);
assert.equal(summary.auditChainValid, true);
assert.ok(summary.ausc > 0.7);

console.log("NPM napi-rs test passed:", summary);
