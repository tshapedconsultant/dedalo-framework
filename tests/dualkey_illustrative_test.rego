package dualkey.illustrative_test

import rego.v1

import data.dualkey.illustrative

# These tests exercise the policy printed in Dédalo™ Unified Edition v6.0.
# The whitepaper says a reference test suite is available upon request and
# does not include it. This file is not that suite.

_now := 1793493000000000000 # 2026-11-01T00:30:00Z

_data := {
	"clock_skew_ns": 0,
	"max_ttl_ns": 7200000000000,
	"role_registry": {
		"tech-1": {"technical_owner"},
		"biz-1": {"business_owner"},
	},
}

_approval(id, role, nonce) := {
	"approver_id": id,
	"role": role,
	"nonce": nonce,
	"payload_hash": "hash-1",
	"model_version": "ebm-1",
	"policy_version": "p-1",
	"signature_verified": true,
	"issued_at": "2026-11-01T00:00:00Z",
	"expires_at": "2026-11-01T01:00:00Z",
}

_input := {
	"policy": {"require_dual_key": true, "version": "p-1"},
	"action": {
		"payload_hash": "hash-1",
		"model_version": "ebm-1",
		"execution_deadline": "2026-11-01T02:00:00Z",
	},
	"approvals": [
		_approval("tech-1", "technical_owner", "n-1"),
		_approval("biz-1", "business_owner", "n-2"),
	],
}

_allow if {
	illustrative.dual_key_ok with input as _input
		with data.clock_skew_ns as _data.clock_skew_ns
		with data.max_ttl_ns as _data.max_ttl_ns
		with data.role_registry as _data.role_registry
		with time.now_ns as _now
}

test_two_distinct_keys_allow if {
	_allow
}

test_missing_second_key_denies if {
	not illustrative.dual_key_ok with input as object.union(_input, {"approvals": [_approval("tech-1", "technical_owner", "n-1")]})
		with data.clock_skew_ns as _data.clock_skew_ns
		with data.max_ttl_ns as _data.max_ttl_ns
		with data.role_registry as _data.role_registry
		with time.now_ns as _now
}

test_same_identity_both_roles_denies if {
	same := [
		_approval("tech-1", "technical_owner", "n-1"),
		_approval("tech-1", "business_owner", "n-2"),
	]
	not illustrative.dual_key_ok with input as object.union(_input, {"approvals": same})
		with data.clock_skew_ns as _data.clock_skew_ns
		with data.max_ttl_ns as _data.max_ttl_ns
		with data.role_registry as {"tech-1": {"technical_owner", "business_owner"}}
		with time.now_ns as _now
}

test_payload_hash_mismatch_denies if {
	bad := object.union(_input, {"action": object.union(_input.action, {"payload_hash": "other"})})
	not illustrative.dual_key_ok with input as bad
		with data.clock_skew_ns as _data.clock_skew_ns
		with data.max_ttl_ns as _data.max_ttl_ns
		with data.role_registry as _data.role_registry
		with time.now_ns as _now
}

test_expired_approval_denies if {
	stale := object.union(_approval("biz-1", "business_owner", "n-2"), {"expires_at": "2026-11-01T00:10:00Z"})
	not illustrative.dual_key_ok with input as object.union(_input, {"approvals": [_approval("tech-1", "technical_owner", "n-1"), stale]})
		with data.clock_skew_ns as _data.clock_skew_ns
		with data.max_ttl_ns as _data.max_ttl_ns
		with data.role_registry as _data.role_registry
		with time.now_ns as _now
}

test_dual_key_not_required_denies if {
	not illustrative.dual_key_ok with input as object.union(_input, {"policy": {"require_dual_key": false, "version": "p-1"}})
		with data.clock_skew_ns as _data.clock_skew_ns
		with data.max_ttl_ns as _data.max_ttl_ns
		with data.role_registry as _data.role_registry
		with time.now_ns as _now
}

_deny(value) if {
	not illustrative.dual_key_ok with input as value
		with data.clock_skew_ns as _data.clock_skew_ns
		with data.max_ttl_ns as _data.max_ttl_ns
		with data.role_registry as _data.role_registry
		with time.now_ns as _now
}

test_model_version_mismatch_denies if {
	changed := object.union(_approval("biz-1", "business_owner", "n-2"), {"model_version": "other"})
	_deny(object.union(_input, {"approvals": [_approval("tech-1", "technical_owner", "n-1"), changed]}))
}

test_policy_version_mismatch_denies if {
	changed := object.union(_approval("biz-1", "business_owner", "n-2"), {"policy_version": "other"})
	_deny(object.union(_input, {"approvals": [_approval("tech-1", "technical_owner", "n-1"), changed]}))
}

test_role_outside_registry_denies if {
	_deny(object.union(_input, {"approvals": [
		_approval("tech-1", "technical_owner", "n-1"),
		_approval("stranger", "business_owner", "n-2"),
	]}))
}

test_repeated_role_denies if {
	not illustrative.dual_key_ok with input as object.union(_input, {"approvals": [
		_approval("tech-1", "technical_owner", "n-1"),
		_approval("biz-1", "technical_owner", "n-2"),
	]})
		with data.clock_skew_ns as _data.clock_skew_ns
		with data.max_ttl_ns as _data.max_ttl_ns
		with data.role_registry as {
			"tech-1": {"technical_owner", "business_owner"},
			"biz-1": {"technical_owner", "business_owner"},
		}
		with time.now_ns as _now
}

test_signature_flag_false_denies if {
	changed := object.union(_approval("biz-1", "business_owner", "n-2"), {"signature_verified": false})
	_deny(object.union(_input, {"approvals": [_approval("tech-1", "technical_owner", "n-1"), changed]}))
}

test_empty_nonce_denies if {
	changed := object.union(_approval("biz-1", "business_owner", "n-2"), {"nonce": ""})
	_deny(object.union(_input, {"approvals": [_approval("tech-1", "technical_owner", "n-1"), changed]}))
}

test_ttl_longer_than_max_denies if {
	changed := object.union(_approval("biz-1", "business_owner", "n-2"), {"expires_at": "2026-11-01T03:00:00Z"})
	_deny(object.union(_input, {"approvals": [_approval("tech-1", "technical_owner", "n-1"), changed]}))
}

test_issued_at_in_the_future_denies if {
	changed := object.union(_approval("biz-1", "business_owner", "n-2"), {"issued_at": "2026-11-01T01:00:00Z", "expires_at": "2026-11-01T02:00:00Z"})
	_deny(object.union(_input, {"approvals": [_approval("tech-1", "technical_owner", "n-1"), changed]}))
}

test_deadline_already_passed_denies if {
	action := object.union(_input.action, {"execution_deadline": "2026-11-01T00:10:00Z"})
	_deny(object.union(_input, {"action": action}))
}

test_clock_skew_allows_a_near_future_issue if {
	late := object.union(_approval("biz-1", "business_owner", "n-2"), {"issued_at": "2026-11-01T00:40:00Z"})
	illustrative.dual_key_ok with input as object.union(_input, {"approvals": [_approval("tech-1", "technical_owner", "n-1"), late]})
		with data.clock_skew_ns as 900000000000
		with data.max_ttl_ns as _data.max_ttl_ns
		with data.role_registry as _data.role_registry
		with time.now_ns as _now
}
