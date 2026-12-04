package com.auth0.jwt.algorithms;

import com.auth0.jwt.exceptions.SignatureGenerationException;
import com.auth0.jwt.exceptions.SignatureVerificationException;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.auth0.jwt.interfaces.MLDSAKeyProvider;

import java.security.InvalidKeyException;
import java.security.Key;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SignatureException;
import java.util.Base64;

/**
 * Subclass representing an ML-DSA (FIPS 204) signing algorithm, used as defined for JOSE in RFC 9964:
 * the pure variant, with an empty context string, over the JWS signing input.
 * <p>
 * This class is thread-safe.
 */
class MLDSAAlgorithm extends Algorithm {

    private static final String FAMILY = "ML-DSA";

    private final MLDSAKeyProvider keyProvider;
    private final CryptoHelper crypto;
    private final String oid;
    private final int signatureLength;

    //Visible for testing
    MLDSAAlgorithm(CryptoHelper crypto, String id, String oid, int signatureLength, MLDSAKeyProvider keyProvider)
            throws IllegalArgumentException {
        super(id, id);
        if (keyProvider == null) {
            throw new IllegalArgumentException("The Key Provider cannot be null.");
        }
        this.keyProvider = keyProvider;
        this.crypto = crypto;
        this.oid = oid;
        this.signatureLength = signatureLength;
    }

    MLDSAAlgorithm(String id, String oid, int signatureLength, MLDSAKeyProvider keyProvider)
            throws IllegalArgumentException {
        this(new CryptoHelper(), id, oid, signatureLength, keyProvider);
    }

    @Override
    public void verify(DecodedJWT jwt) throws SignatureVerificationException {
        try {
            byte[] signatureBytes = Base64.getUrlDecoder().decode(jwt.getSignature());
            PublicKey publicKey = keyProvider.getPublicKeyById(jwt.getKeyId());
            if (publicKey == null) {
                throw new IllegalStateException("The given Public Key is null.");
            }
            validateKey(publicKey);
            if (signatureBytes.length != signatureLength) {
                throw new SignatureException("Invalid " + getName() + " signature length.");
            }
            boolean valid = crypto.verifySignatureFor(
                    getDescription(), publicKey, jwt.getHeader(), jwt.getPayload(), signatureBytes);
            if (!valid) {
                throw new SignatureVerificationException(this);
            }
        } catch (NoSuchAlgorithmException | SignatureException | InvalidKeyException
                 | IllegalArgumentException | IllegalStateException e) {
            throw new SignatureVerificationException(this, e);
        }
    }

    @Override
    public byte[] sign(byte[] headerBytes, byte[] payloadBytes) throws SignatureGenerationException {
        try {
            PrivateKey privateKey = signingKey();
            return checkLength(crypto.createSignatureFor(getDescription(), privateKey, headerBytes, payloadBytes));
        } catch (NoSuchAlgorithmException | SignatureException | InvalidKeyException | IllegalStateException e) {
            throw new SignatureGenerationException(this, e);
        }
    }

    @Override
    public byte[] sign(byte[] contentBytes) throws SignatureGenerationException {
        try {
            PrivateKey privateKey = signingKey();
            return checkLength(crypto.createSignatureFor(getDescription(), privateKey, contentBytes));
        } catch (NoSuchAlgorithmException | SignatureException | InvalidKeyException | IllegalStateException e) {
            throw new SignatureGenerationException(this, e);
        }
    }

    @Override
    public String getSigningKeyId() {
        return keyProvider.getPrivateKeyId();
    }

    private PrivateKey signingKey() throws InvalidKeyException {
        PrivateKey privateKey = keyProvider.getPrivateKey();
        if (privateKey == null) {
            throw new IllegalStateException("The given Private Key is null.");
        }
        validateKey(privateKey);
        return privateKey;
    }

    private byte[] checkLength(byte[] signature) throws SignatureException {
        if (signature.length != signatureLength) {
            throw new SignatureException("Unexpected " + getName() + " signature length.");
        }
        return signature;
    }

    /**
     * Rejects a key that is not an ML-DSA key, or that belongs to another ML-DSA parameter set.
     * Providers name these keys differently: the parameter set ("ML-DSA-65"), the family ("ML-DSA") or the
     * algorithm OID. When only the family is reported the security provider enforces the parameter set.
     */
    private void validateKey(Key key) throws InvalidKeyException {
        String keyAlgorithm = key.getAlgorithm();
        if (keyAlgorithm == null) {
            throw new InvalidKeyException("The given Key has no algorithm.");
        }
        boolean matches = keyAlgorithm.equalsIgnoreCase(getName())
                || keyAlgorithm.equalsIgnoreCase(FAMILY)
                || keyAlgorithm.equals(oid);
        if (!matches) {
            throw new InvalidKeyException(
                    "The given Key is for " + keyAlgorithm + " and cannot be used with " + getName() + ".");
        }
    }

    //Visible for testing
    static MLDSAKeyProvider providerForKeys(final PublicKey publicKey, final PrivateKey privateKey) {
        if (publicKey == null && privateKey == null) {
            throw new IllegalArgumentException("Both provided Keys cannot be null.");
        }
        return new MLDSAKeyProvider() {
            @Override
            public PublicKey getPublicKeyById(String keyId) {
                return publicKey;
            }

            @Override
            public PrivateKey getPrivateKey() {
                return privateKey;
            }

            @Override
            public String getPrivateKeyId() {
                return null;
            }
        };
    }
}
