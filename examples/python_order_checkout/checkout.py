"""Realistic multi-step order checkout demo for live WhyBranch Python diffing.

Run live differential tracing in one command:
    whybranch demo --kind python
or:
    whybranch run-py \\
      --a "examples/python_order_checkout/checkout.py --user alice --coupon SAVE20" \\
      --b "examples/python_order_checkout/checkout.py --user bob --coupon SAVE20"
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass


@dataclass
class UserProfile:
    username: str
    tier: str
    email_verified: bool
    region: str
    account_age_days: int


USERS = {
    "alice": UserProfile("alice", tier="pro", email_verified=True, region="EU-WEST", account_age_days=12),
    "bob": UserProfile("bob", tier="pro", email_verified=True, region="EU-WEST", account_age_days=45),
}

CART_ITEMS = [
    {"sku": "WIDGET-1", "price": 29.0, "qty": 2},
    {"sku": "GADGET-7", "price": 45.0, "qty": 1},
    {"sku": "CABLE-3", "price": 12.0, "qty": 3},
]


def compute_subtotal(items: list[dict]) -> float:
    total = 0.0
    for item in items:
        total += item["price"] * item["qty"]
    return total


def evaluate_coupon_eligibility(user: UserProfile, coupon: str, subtotal: float) -> tuple[bool, str]:
    if not user.email_verified:
        return False, "ERR_EMAIL_UNVERIFIED"
    if subtotal < 50.0:
        return False, "ERR_MIN_SPEND"
    if coupon == "SAVE20":
        # Subtle business rule: promo requires account age >= 30 days!
        min_age = 30
        eligible = user.account_age_days >= min_age
        if not eligible:
            return False, "ERR_ACCOUNT_TOO_NEW"
    return True, "OK"


def process_checkout(username: str, coupon: str) -> dict:
    user = USERS[username]
    subtotal = compute_subtotal(CART_ITEMS)
    ok, reason = evaluate_coupon_eligibility(user, coupon, subtotal)
    if not ok:
        return {"status": "rejected", "reason": reason, "total": subtotal}
    discount = round(subtotal * 0.20, 2)
    final_total = round(subtotal - discount, 2)
    return {"status": "approved", "discount": discount, "total": final_total}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--user", default="alice")
    parser.add_argument("--coupon", default="SAVE20")
    args = parser.parse_args()
    result = process_checkout(args.user, args.coupon)
    print(result)
    return 0 if result["status"] == "approved" else 1


if __name__ == "__main__":
    raise SystemExit(main())
