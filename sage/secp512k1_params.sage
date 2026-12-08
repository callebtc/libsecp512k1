"""Prime order of finite field underlying secp512k1 (2^512 - 115401765)"""
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF91F1BDB

"""Finite field underlying secp512k1"""
F = FiniteField(P)

"""Elliptic curve secp512k1: y^2 = x^3 + 3"""
C = EllipticCurve([F(0), F(3)])

"""Base point of secp512k1 (SHA512('secp512k1 generator:0'), even y)"""
G = C.lift_x(0x5C09747717FD1CCBC3ACA3C3EF3C6D6AB648BFE2744A58DC60683C883961072CB21BC16CCC727FA042AC65DDA7549F812720C1A3A5718F1918141759F7C58C5A)
if int(G[1]) & 1:
    # G.y is even
    G = -G

"""Prime order of secp512k1"""
N = C.order()

"""Finite field of scalars of secp512k1"""
Z = FiniteField(N)

""" Beta value of secp512k1 non-trivial endomorphism: lambda * (x, y) = (beta * x, y)"""
BETA = F(5)^((P-1)/3)

""" Lambda value of secp512k1 non-trivial endomorphism: lambda * (x, y) = (beta * x, y)"""
LAMBDA = Z(3)^((N-1)/3)

assert is_prime(P)
assert is_prime(N)

assert BETA != F(1)
assert BETA^3 == F(1)
assert BETA^2 + BETA + 1 == 0

assert LAMBDA != Z(1)
assert LAMBDA^3 == Z(1)
assert LAMBDA^2 + LAMBDA + 1 == 0

assert Integer(LAMBDA)*G == C(BETA*G[0], G[1])
