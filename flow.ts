/**
 * Run: bun flow.ts
 * No packages, RPC, UI, real keys, or actual cryptography.
 * Both signing methods below are deliberately forgeable public-data stubs.
 * The Solidity files define the future on-chain boundary; this runs in memory.
 */

type Hex = `0x${string}`;
type Action = { to: Hex; value: bigint; data: Hex };
type Operation = {
  actions: Action[];
  allowFailureMap: bigint;
  nonce: bigint;
  deadline: bigint;
};
type Approval = { signerId: number; signature: Hex };
type Domain = { chainId: bigint; dao: Hex; admin: Hex; keyVersion: bigint };
type Scheme = "classical" | "pq";

const VALID = "0x1626ba7e";
const INVALID = "0xffffffff";
const address = (byte: string): Hex => `0x${byte.repeat(20)}`;
const concat = (...parts: Hex[]): Hex =>
  `0x${parts.map((x) => x.slice(2)).join("")}`;

// STUB: SHA-256 of JSON, NOT Ethereum keccak256(abi.encode(...)).
// Replace this with identical ABI encoding + hashing on client and contract.
// Tagged bigint strings retain exact integers without Number conversion.
function hashStub(value: unknown): Hex {
  const json = JSON.stringify(value, (_, v) =>
    typeof v === "bigint" ? `${v}n` : v,
  );
  return `0x${new Bun.CryptoHasher("sha256").update(json).digest("hex")}`;
}

function executionHash(operation: Operation): Hex {
  return hashStub(["OSxAdmin.execute.v1", operation]);
}

function signingDigest(domain: Domain, operationHash: Hex): Hex {
  return hashStub(["OSxAdmin.signature.v1", domain, operationHash]);
}

// A real classical signer signs the exact digest with an ECDSA private key.
// A real verifier uses ecrecover (with canonical-signature checks), then
// compares the recovered address against the authorized owner.
function classicalSignStub(owner: Hex, digest: Hex): Hex {
  return concat(digest, owner);
}
function classicalVerifyStub(owner: Hex, digest: Hex, signature: Hex): boolean {
  return signature === classicalSignStub(owner, digest);
}

// A real PQ signer holds a separate secret key (e.g. ML-DSA), signs the raw
// digest bytes, and agrees with the verifier on algorithm/parameters/context.
// This publicKey || digest layout matches MockPQVerifier.sol's mock only.
function pqSignStub(publicKey: Hex, digest: Hex): Hex {
  return concat(publicKey, digest);
}
function pqVerifyStub(publicKey: Hex, digest: Hex, signature: Hex): boolean {
  return signature === pqSignStub(publicKey, digest);
}

class MockDAO {
  private executePermission = new Set<Hex>();
  executions = 0;

  constructor(readonly address: Hex) {}

  // Simulates installation by authorized governance, not a public DAO API.
  installAdmin(admin: Hex) {
    this.executePermission.add(admin);
  }

  execute(
    caller: Hex,
    callId: Hex,
    actions: Action[],
    allowFailureMap: bigint,
  ) {
    if (!this.executePermission.has(caller))
      throw new Error("DAO permission denied");
    this.executions++;
    console.log("  DAO.execute", {
      caller,
      callId,
      actionCount: actions.length,
      allowFailureMap,
    });
    // STUB: a real OSx DAO calls each target using its own address/balance.
    // No funds move here; target success/failure behavior is not simulated.
  }
}

class AdminStub {
  nonce = 0n;

  constructor(
    readonly scheme: Scheme,
    readonly domain: Domain,
    readonly dao: MockDAO,
    readonly keys: readonly Hex[],
    readonly threshold: number,
  ) {
    if (
      threshold < 1 ||
      threshold > keys.length ||
      !Number.isInteger(threshold)
    ) {
      throw new Error("Invalid threshold");
    }
    if (new Set(keys).size !== keys.length)
      throw new Error("Duplicate authorized key");
  }

  // ERC-1271-shaped read-only check. An actual call receives `bytes`, decoded
  // as an Approval[] bundle; this stub uses plain objects, without ABI encoding.
  isValidSignature(operationHash: Hex, approvals: Approval[]): string {
    const digest = signingDigest(this.domain, operationHash);
    const seen = new Set<number>();
    const verify =
      this.scheme === "classical" ? classicalVerifyStub : pqVerifyStub;

    for (const approval of approvals) {
      const { signerId, signature } = approval;
      if (
        !Number.isInteger(signerId) ||
        signerId < 0 ||
        signerId >= this.keys.length
      ) {
        return INVALID;
      }
      if (seen.has(signerId)) return INVALID;
      if (!verify(this.keys[signerId]!, digest, signature)) return INVALID;
      seen.add(signerId);
    }
    return seen.size >= this.threshold ? VALID : INVALID;
  }

  execute(operation: Operation, approvals: Approval[], now: bigint) {
    if (operation.nonce !== this.nonce) throw new Error("Invalid nonce");
    if (now > operation.deadline) throw new Error("Expired");
    const hash = executionHash(operation);
    if (this.isValidSignature(hash, approvals) !== VALID)
      throw new Error("Invalid signatures");

    // Consume the nonce before external execution. Simulate EVM rollback if
    // the DAO throws; this is not a general EVM transaction simulator.
    this.nonce++;
    try {
      this.dao.execute(
        this.domain.admin,
        hash,
        operation.actions,
        operation.allowFailureMap,
      );
    } catch (error) {
      this.nonce--;
      throw error;
    }
  }
}

function signOnClient(
  admin: AdminStub,
  operation: Operation,
  ids: number[],
): Approval[] {
  // Real client: show decoded actions, confirm domain/chain/nonce/expiry,
  // then request signatures from separate devices holding the secret keys.
  const digest = signingDigest(admin.domain, executionHash(operation));
  const sign = admin.scheme === "classical" ? classicalSignStub : pqSignStub;
  return ids.map((signerId) => ({
    signerId,
    signature: sign(admin.keys[signerId]!, digest),
  }));
}

function relayStub(
  admin: AdminStub,
  operation: Operation,
  approvals: Approval[],
  now: bigint,
) {
  // Real relayer: ABI-encode execute(...) and submit an ordinary Ethereum
  // transaction. Its ECDSA signature pays gas; it grants no admin authority.
  admin.execute(operation, approvals, now);
}

function expectRejected(label: string, action: () => void) {
  try {
    action();
  } catch (error) {
    console.log(`  rejected ${label}: ${(error as Error).message}`);
    return;
  }
  throw new Error(`Expected rejection: ${label}`);
}

console.log(
  "INSECURE MOCK DEMO: all signatures can be forged; nothing is deployed.",
);

for (const scheme of ["classical", "pq"] as const) {
  console.log(
    `\n${scheme.toUpperCase()}: 2-of-3 signers -> relayer -> ERC-1271 admin -> OSx DAO`,
  );
  const dao = new MockDAO(address("11"));
  const domain: Domain = {
    chainId: 1n,
    dao: dao.address,
    admin: address(scheme === "classical" ? "22" : "33"),
    keyVersion: 1n,
  };
  const keys =
    scheme === "classical"
      ? [address("aa"), address("bb"), address("cc")]
      : [
          hashStub("pq-public-key-A"),
          hashStub("pq-public-key-B"),
          hashStub("pq-public-key-C"),
        ];
  const admin = new AdminStub(scheme, domain, dao, keys, 2);
  dao.installAdmin(domain.admin);

  const now = 1_800_000_000n; // Deterministic demo clock; real contract uses block.timestamp.
  const operation: Operation = {
    actions: [{ to: address("44"), value: 0n, data: "0x12345678" }],
    allowFailureMap: 0n,
    nonce: admin.nonce,
    deadline: now + 3600n,
  };
  const approvals = signOnClient(admin, operation, [0, 2]);

  expectRejected("below threshold", () =>
    relayStub(admin, operation, approvals.slice(0, 1), now),
  );
  expectRejected("duplicate signer", () =>
    relayStub(admin, operation, [approvals[0]!, approvals[0]!], now),
  );
  expectRejected("changed action", () =>
    relayStub(
      admin,
      {
        ...operation,
        actions: [{ ...operation.actions[0]!, value: 1n }],
      },
      approvals,
      now,
    ),
  );
  expectRejected("expired operation", () =>
    relayStub(admin, operation, approvals, now + 3601n),
  );
  expectRejected("unauthorized DAO caller", () =>
    dao.execute(address("55"), executionHash(operation), operation.actions, 0n),
  );

  relayStub(admin, operation, approvals, now);
  expectRejected("replay", () => relayStub(admin, operation, approvals, now));
  if (admin.nonce !== 1n || dao.executions !== 1)
    throw new Error("Unexpected execution state");

  // Valid signature != executable transaction: ERC-1271 does not consume nonces.
  console.log(
    "  signature remains valid:",
    admin.isValidSignature(executionHash(operation), approvals),
  );
  console.log("  executions:", dao.executions, "next nonce:", admin.nonce);
}
