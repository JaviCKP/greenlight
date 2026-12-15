# Brittle vs. Invariant Audit Rubric (`SAFE_TO_RELAX` vs. `KEEP_STRICT`)

Load this reference when auditing an existing test suite to remove change-detector fragility without ever weakening real correctness or security coverage.

---

## 1. Classification Rubric

### `KEEP_STRICT` — Never Soften, Never Delete
| Category | Examples | Why It Must Stay Strict |
| :--- | :--- | :--- |
| **Multi-tenant / RLS isolation** | Tenant A cannot read/update/delete Tenant B rows under `FORCE ROW LEVEL SECURITY` | Silent cross-tenant data leaks are catastrophic |
| **ACL / RBAC / Forbidden actions** | Read-only role rejected on write endpoint; banned tool/SQL verb blocked fail-closed | Prevents privilege escalation regressions |
| **Wire / API / Tool schema contracts** | Every payload validates against OpenAPI / JSON Schema (via `jsonschema-rs`) | Protects external clients and LLM tool callers |
| **Canonical determinism** | End-to-end replay produces exact canonical SHA-256 hash or normalized output | Proves optimizations didn't alter business output |
| **Persistence / Audit invariants** | Append-only audit log rejects `UPDATE`/`DELETE`; idempotency keys prevent double-charges | Guarantees financial/compliance integrity |
| **Production safety guards** | Prod settings enforce strong password hasher, `DEBUG=False`, HTTPS/CSRF flags | Prevents test-only speedups from leaking to prod |

### `SAFE_TO_RELAX` — Replace with Structural / Behavioral Invariants
| Anti-Pattern (Brittle) | Why It Hurts | High-Signal Replacement |
| :--- | :--- | :--- |
| **Hardcoded magic counts** (`assert len(tools) == 36`) | Breaks on every single feature PR; invites rubber-stamp number bumping | Assert `REQUIRED_CORE_TOOLS <= set(tools)`, unique names, valid schema for every tool, and `FORBIDDEN_TOOLS.isdisjoint(tools)` |
| **Mirrored registries** (`EXPECTED_DJANGO_APPS == settings.INSTALLED_APPS`, hardcoded list of 40 UI primitives) | Duplicates source code in tests ("paralysis by analysis") | Assert required security/middleware apps are present in correct order (`SecurityMiddleware` before `SessionMiddleware`) and no dev-only app leaks into prod |
| **Snapshot dumps of full DOM / CSS classes** | Breaks on any Tailwind class tweak or wrapper `<div>` | Query by accessible role/label (`getByRole('button', { name: /save/i })`) and assert user-visible state/behavior |
| **Testing framework internals** | Asserts Django ORM SQL string formatting or React internal fiber fields | Assert observable inputs → persisted state / rendered output / HTTP response |
| **Duplicate E2E permutations** | Runs 15 full browser logins to test 15 email validation regex edge cases | Test 15 edge cases in a 2ms unit test + 1 E2E login journey |

---

## 2. Concrete Before / After Rewrites

### Example 1: Tool Registry Contract (Python)
**Before (brittle change-detector):**
```python
def test_registered_tools_exact_list():
    tools = load_tool_registry()
    assert len(tools) == 36
    assert sorted(tools.keys()) == [
        "create_invoice", "delete_draft", # ... 34 more names copied from src/
    ]
```

**After (strict invariant, zero feature-PR friction):**
```python
def test_registered_tools_satisfy_contract():
    tools = load_tool_registry()
    names = [t.name for t in tools]
    assert len(names) == len(set(names)), "Duplicate tool names"
    assert {"create_invoice", "get_customer"} <= set(names)
    assert {"raw_sql_exec", "drop_table"}.isdisjoint(names)  # Fail-closed guard
    for tool in tools:
        assert_valid_json_schema(tool.input_schema)          # Enforced on EVERY new tool
        assert tool.required_permission in VALID_PERMISSIONS # Prevents unguarded endpoints
```
*Result:* Adding tool #37 no longer breaks tests — **unless** tool #37 has an invalid schema, duplicate name, missing permission, or forbidden name!

### Example 2: Component Test (Vitest / RTL)
**Before (brittle DOM + unnecessary `vi.mock` forcing `isolate: true`):**
```ts
vi.mock('../api/client');
expect(container.querySelector('.card > div:nth-child(2) > span.text-red-500')?.textContent)
  .toBe('Invalid email address.');
```

**After (accessible behavior + injected client, runs in `isolate: false`):**
```ts
render(<InviteForm onSubmit={vi.fn().mockRejectedValue(new ValidationError('email'))} />);
await user.click(screen.getByRole('button', { name: /send invite/i }));
expect(await screen.findByRole('alert')).toHaveTextContent(/invalid email/i);
```
