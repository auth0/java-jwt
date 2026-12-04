package com.auth0.jwt.interfaces;

import java.security.PrivateKey;
import java.security.PublicKey;

/**
 * ML-DSA (FIPS 204) Public/Private Key provider.
 * <p>
 * ML-DSA keys have no dedicated type in {@code java.security.interfaces} on the Java versions this library
 * supports, so the general {@link PublicKey} and {@link PrivateKey} types are used.
 */
public interface MLDSAKeyProvider extends KeyProvider<PublicKey, PrivateKey> {
}
