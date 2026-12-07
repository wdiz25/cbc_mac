import forgery
import cbc_mac

TARGET = b"from=alice&to=mallory&amount=1000000&note=rent!!"
TRIALS = 100

def demo() -> None:
    oracle = forgery.Oracle()
    forged = forgery.forge(oracle.query, TARGET)

    for (msg, tag) in oracle.queried:
        print(f"Query: {msg.hex()}")
        print(f"Tag:   {tag.hex() if tag else 'None'}")
    print(f"Forged Tag:     {forged.hex()}")
    print(f"Target Queried: {oracle.was_queried(TARGET)}")
    print(f"Verify:         {oracle.verify(TARGET, forged)}")

def trials() -> None:
    successes = 0
    for _ in range(TRIALS):
        oracle = forgery.Oracle()
        forged = forgery.forge(oracle.query, TARGET)
        if not oracle.was_queried(TARGET) and oracle.verify(TARGET, forged):
            successes += 1
    print(f"Successful Forgeries: {successes}/{TRIALS}")

def fixed_length() -> None:
    oracle = forgery.Oracle(fixed_blocks=3)
    try:
        forgery.forge(oracle.query, TARGET)
    except ValueError as e:
        msg, _ = oracle.queried[-1]
        print(f"Attack failed at query {len(oracle.queried)}: {msg.hex()} ({len(msg) // cbc_mac.BLOCK} block)")
        print(f"Oracle error: {e}")

def main() -> None:
    print("--- Forgery Demo ---")
    demo()
    print("\n--- 100 Trials ---")
    trials()
    print("\n--- Fixed-Length (3 blocks) ---")
    fixed_length()

if __name__ == "__main__":
    main()