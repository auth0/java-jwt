package com.auth0.jwt.algorithms;

import com.auth0.jwt.JWT;
import com.auth0.jwt.exceptions.SignatureGenerationException;
import com.auth0.jwt.exceptions.SignatureVerificationException;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.junit.Assert.assertThrows;

/**
 * Two independent ML-DSA implementations must agree on tokens: the JDK's own (Java 24 and later) and BouncyCastle.
 * BouncyCastle is deliberately not registered here, so the library itself runs on the JDK's implementation.
 * Skipped on JVMs without native ML-DSA.
 */
public class MLDSAInteropTest {

    private static final String[] SETS = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};
    private final Provider bc = new BouncyCastleProvider();

    @Before
    public void requireNativeMlDsa() {
        boolean nativeSupport = true;
        try {
            Signature.getInstance("ML-DSA-65");
        } catch (NoSuchAlgorithmException e) {
            nativeSupport = false;
        }
        Assume.assumeTrue("this JVM has no native ML-DSA", nativeSupport);
    }

    private static Algorithm algorithm(String set, PublicKey publicKey, PrivateKey privateKey) {
        switch (set) {
            case "ML-DSA-44":
                return Algorithm.MLDSA44(publicKey, privateKey);
            case "ML-DSA-65":
                return Algorithm.MLDSA65(publicKey, privateKey);
            default:
                return Algorithm.MLDSA87(publicKey, privateKey);
        }
    }

    @Test
    public void tokensSignedOnTheJdkVerifyWithBouncyCastle() throws Exception {
        for (String set : SETS) {
            KeyPair jdk = KeyPairGenerator.getInstance(set).generateKeyPair();
            String token = JWT.create().withIssuer("auth0").sign(algorithm(set, null, jdk.getPrivate()));
            String[] parts = token.split("\\.");

            PublicKey sameKeyInBc = KeyFactory.getInstance(set, bc)
                    .generatePublic(new X509EncodedKeySpec(jdk.getPublic().getEncoded()));
            Signature verifier = Signature.getInstance(set, bc);
            verifier.initVerify(sameKeyInBc);
            verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.UTF_8));
            assertThat(set, verifier.verify(Base64.getUrlDecoder().decode(parts[2])), is(true));
        }
    }

    @Test
    public void tokensSignedWithBouncyCastleVerifyOnTheJdk() throws Exception {
        for (String set : SETS) {
            KeyPair bcKeys = KeyPairGenerator.getInstance(set, bc).generateKeyPair();
            String header = Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(("{\"alg\":\"" + set + "\",\"typ\":\"JWT\"}").getBytes(StandardCharsets.UTF_8));
            String payload = Base64.getUrlEncoder().withoutPadding()
                    .encodeToString("{\"iss\":\"auth0\"}".getBytes(StandardCharsets.UTF_8));
            Signature signer = Signature.getInstance(set, bc);
            signer.initSign(bcKeys.getPrivate());
            signer.update((header + "." + payload).getBytes(StandardCharsets.UTF_8));
            String token = header + "." + payload + "."
                    + Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign());

            PublicKey sameKeyInJdk = KeyFactory.getInstance(set)
                    .generatePublic(new X509EncodedKeySpec(bcKeys.getPublic().getEncoded()));
            JWT.require(algorithm(set, sameKeyInJdk, null)).withIssuer("auth0").build().verify(token);
        }
    }

    @Test
    public void theJdkRejectsAKeyFromAnotherParameterSet() throws Exception {
        for (String set : SETS) {
            for (String keySet : SETS) {
                if (set.equals(keySet)) {
                    continue;
                }
                KeyPair wrong = KeyPairGenerator.getInstance(keySet).generateKeyPair();
                assertThrows(set + " with " + keySet, SignatureGenerationException.class,
                        () -> JWT.create().sign(algorithm(set, null, wrong.getPrivate())));

                KeyPair right = KeyPairGenerator.getInstance(set).generateKeyPair();
                String token = JWT.create().sign(algorithm(set, null, right.getPrivate()));
                assertThrows(set + " with " + keySet, SignatureVerificationException.class,
                        () -> algorithm(set, wrong.getPublic(), null).verify(JWT.decode(token)));
            }
        }
    }
}
