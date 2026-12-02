# Business logic testing

**Goal:** find violations of the application's *intended rules* (money, quotas, workflow, trust) that scanners cannot see.
**Model routing:** this is mostly reasoning work - modelling the rules, finding invariants to break (reasoning tier). Execution tier runs the agreed test steps.

## Method
1. **Write the rules down.** For one feature (checkout, invites, coupons, subscriptions, file sharing, referrals): actors, states, allowed transitions, invariants (price*qty = total, one coupon per order, seats <= plan). Store as a lead with the invariants in `hypothesis`.
2. **Attack the invariants**, one at a time:
   - **Workflow:** skip, repeat, or reorder steps; call later-step endpoints directly; replay finished steps.
   - **Numeric:** negative/zero/huge/fractional values, rounding, currency/units, integer limits.
   - **Race conditions:** concurrent use of single-use resources - only with a tiny, explicit concurrency (2-5 requests) set in `program.yaml`, on your own resources, and only if the policy does not prohibit it.
   - **Trust boundaries:** client-supplied prices/roles/flags, replayed signed values, tenant crossing.
   - **Resource abuse:** free-tier limits, referral/credit loops - prove with the minimum number of iterations.
3. **Prove impact in business terms** (money gained, limit bypassed, access obtained) using your own test accounts and resources. Do not complete real purchases or affect real users; use test/sandbox modes the policy provides.

## Record
Lead -> finding with clear reproduction of the rule violated; note why it is not "expected behavior" (cite UI text, docs, or other flows).

## Stop if
Testing would create real financial transactions, spam third parties, or exhaust shared resources.
