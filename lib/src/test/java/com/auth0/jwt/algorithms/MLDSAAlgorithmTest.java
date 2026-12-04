package com.auth0.jwt.algorithms;

import com.auth0.jwt.JWT;
import com.auth0.jwt.exceptions.AlgorithmMismatchException;
import com.auth0.jwt.exceptions.SignatureGenerationException;
import com.auth0.jwt.exceptions.SignatureVerificationException;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.auth0.jwt.interfaces.MLDSAKeyProvider;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.AfterClass;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;
import static org.junit.Assert.assertThrows;

/**
 * These tests register BouncyCastle as the preferred provider so that ML-DSA is available on every Java version.
 */
public class MLDSAAlgorithmTest {

    private static final Provider bcProvider = new BouncyCastleProvider();
    private static final String[] SETS = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};
    private static final int[] SIGNATURE_LENGTHS = {2420, 3309, 4627};
    private static final Map<String, KeyPair> keys = new LinkedHashMap<>();
    private static final Map<String, KeyPair> otherKeys = new LinkedHashMap<>();
    private static KeyPair rsaKeys;

    @BeforeClass
    public static void setUp() throws Exception {
        Security.insertProviderAt(bcProvider, 1);
        for (String set : SETS) {
            keys.put(set, KeyPairGenerator.getInstance(set, bcProvider).generateKeyPair());
            otherKeys.put(set, KeyPairGenerator.getInstance(set, bcProvider).generateKeyPair());
        }
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        rsaKeys = rsa.generateKeyPair();
    }

    @AfterClass
    public static void tearDown() {
        Security.removeProvider(bcProvider.getName());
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

    private static Algorithm algorithm(String set) {
        return algorithm(set, keys.get(set).getPublic(), keys.get(set).getPrivate());
    }

    private static String flip(String token, int part) {
        String[] parts = token.split("\\.");
        byte[] bytes = Base64.getUrlDecoder().decode(parts[part]);
        bytes[bytes.length / 2] ^= 0x01;
        parts[part] = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        return String.join(".", parts);
    }

    @Test
    public void shouldSignAndVerifyWithEveryParameterSet() {
        for (int i = 0; i < SETS.length; i++) {
            Algorithm algorithm = algorithm(SETS[i]);
            String token = JWT.create().withIssuer("auth0").withClaim("n", i).sign(algorithm);

            DecodedJWT decoded = JWT.require(algorithm).withIssuer("auth0").build().verify(token);
            assertThat(decoded.getAlgorithm(), is(SETS[i]));
            assertThat(decoded.getClaim("n").asInt(), is(i));
            assertThat(algorithm.getName(), is(SETS[i]));
            assertThat(Base64.getUrlDecoder().decode(decoded.getSignature()).length, is(SIGNATURE_LENGTHS[i]));
        }
    }

    @Test
    public void shouldProduceSignaturesThatThePlainJcaApiVerifies() throws Exception {
        for (String set : SETS) {
            String token = JWT.create().withSubject("interop").sign(algorithm(set));
            String[] parts = token.split("\\.");

            Signature verifier = Signature.getInstance(set, bcProvider);
            verifier.initVerify(keys.get(set).getPublic());
            verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.UTF_8));
            assertThat(verifier.verify(Base64.getUrlDecoder().decode(parts[2])), is(true));
        }
    }

    @Test
    public void shouldVerifySignaturesMadeByThePlainJcaApi() throws Exception {
        for (String set : SETS) {
            String header = Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(("{\"alg\":\"" + set + "\",\"typ\":\"JWT\"}").getBytes(StandardCharsets.UTF_8));
            String payload = Base64.getUrlEncoder().withoutPadding()
                    .encodeToString("{\"iss\":\"auth0\"}".getBytes(StandardCharsets.UTF_8));
            Signature signer = Signature.getInstance(set, bcProvider);
            signer.initSign(keys.get(set).getPrivate());
            signer.update((header + "." + payload).getBytes(StandardCharsets.UTF_8));
            String token = header + "." + payload + "."
                    + Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign());

            JWT.require(algorithm(set)).withIssuer("auth0").build().verify(token);
        }
    }

    @Test
    public void shouldSignWithTheDeprecatedSingleArrayMethod() {
        for (String set : SETS) {
            Algorithm algorithm = algorithm(set);
            String content = "eyJhbGciOiJub25lIn0.eyJpc3MiOiJhdXRoMCJ9";
            byte[] signature = algorithm.sign(content.getBytes(StandardCharsets.UTF_8));
            String token = content + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(signature);
            algorithm.verify(JWT.decode(token));
        }
    }

    @Test
    public void shouldFailWhenThePayloadIsChanged() {
        for (String set : SETS) {
            Algorithm algorithm = algorithm(set);
            String token = JWT.create().withIssuer("auth0").withClaim("admin", false).sign(algorithm);
            String[] parts = token.split("\\.");
            String forged = Base64.getUrlEncoder().withoutPadding()
                    .encodeToString("{\"iss\":\"auth0\",\"admin\":true}".getBytes(StandardCharsets.UTF_8));
            String tampered = parts[0] + "." + forged + "." + parts[2];
            assertThrows(set, SignatureVerificationException.class, () -> algorithm.verify(JWT.decode(tampered)));
        }
    }

    @Test
    public void shouldFailWhenTheSignatureIsChanged() {
        for (String set : SETS) {
            Algorithm algorithm = algorithm(set);
            String token = JWT.create().withIssuer("auth0").sign(algorithm);
            assertThrows(set, SignatureVerificationException.class,
                    () -> algorithm.verify(JWT.decode(flip(token, 2))));
        }
    }

    @Test
    public void shouldFailWhenTheSignatureHasTheWrongLength() {
        for (String set : SETS) {
            Algorithm algorithm = algorithm(set);
            String token = JWT.create().withIssuer("auth0").sign(algorithm);
            String[] parts = token.split("\\.");
            byte[] signature = Base64.getUrlDecoder().decode(parts[2]);
            byte[] shorter = java.util.Arrays.copyOf(signature, signature.length - 1);
            byte[] longer = java.util.Arrays.copyOf(signature, signature.length + 1);
            for (byte[] bad : new byte[][]{shorter, longer, new byte[0]}) {
                String tampered = parts[0] + "." + parts[1] + "."
                        + Base64.getUrlEncoder().withoutPadding().encodeToString(bad);
                SignatureVerificationException e = assertThrows(set, SignatureVerificationException.class,
                        () -> algorithm.verify(JWT.decode(tampered)));
                assertThat(e.getCause(), is(instanceOf(SignatureException.class)));
            }
        }
    }

    @Test
    public void shouldFailWhenVerifyingWithAnotherKey() {
        for (String set : SETS) {
            String token = JWT.create().withIssuer("auth0").sign(algorithm(set));
            Algorithm other = algorithm(set, otherKeys.get(set).getPublic(), null);
            assertThrows(set, SignatureVerificationException.class, () -> other.verify(JWT.decode(token)));
        }
    }

    @Test
    public void shouldRejectAKeyFromAnotherParameterSet() {
        for (String set : SETS) {
            for (String keySet : SETS) {
                if (set.equals(keySet)) {
                    continue;
                }
                Algorithm wrongPrivate = algorithm(set, null, keys.get(keySet).getPrivate());
                SignatureGenerationException signing = assertThrows(set + " with " + keySet,
                        SignatureGenerationException.class,
                        () -> JWT.create().withIssuer("auth0").sign(wrongPrivate));
                assertThat(signing.getCause(), is(instanceOf(InvalidKeyException.class)));

                String token = JWT.create().withIssuer("auth0").sign(algorithm(set));
                Algorithm wrongPublic = algorithm(set, keys.get(keySet).getPublic(), null);
                SignatureVerificationException verifying = assertThrows(set + " with " + keySet,
                        SignatureVerificationException.class, () -> wrongPublic.verify(JWT.decode(token)));
                assertThat(verifying.getCause(), is(instanceOf(InvalidKeyException.class)));
            }
        }
    }

    @Test
    public void shouldRejectAKeyOfAnotherAlgorithm() {
        for (String set : SETS) {
            Algorithm rsaPrivate = algorithm(set, null, rsaKeys.getPrivate());
            SignatureGenerationException signing = assertThrows(SignatureGenerationException.class,
                    () -> JWT.create().sign(rsaPrivate));
            assertThat(signing.getCause(), is(instanceOf(InvalidKeyException.class)));

            String token = JWT.create().sign(algorithm(set));
            Algorithm rsaPublic = algorithm(set, rsaKeys.getPublic(), null);
            SignatureVerificationException verifying = assertThrows(SignatureVerificationException.class,
                    () -> rsaPublic.verify(JWT.decode(token)));
            assertThat(verifying.getCause(), is(instanceOf(InvalidKeyException.class)));
        }
    }

    @Test
    public void shouldNotVerifyATokenOfAnotherParameterSet() {
        String token = JWT.create().withIssuer("auth0").sign(algorithm("ML-DSA-65"));
        assertThrows(AlgorithmMismatchException.class,
                () -> JWT.require(algorithm("ML-DSA-44")).build().verify(token));
        assertThrows(AlgorithmMismatchException.class,
                () -> JWT.require(Algorithm.RSA256((java.security.interfaces.RSAPublicKey) rsaKeys.getPublic(), null))
                        .build().verify(token));
    }

    @Test
    public void shouldNotVerifyAnRsaTokenRelabelledAsMlDsa() {
        String rsaToken = JWT.create().withIssuer("auth0").sign(Algorithm.RSA256(
                (java.security.interfaces.RSAPublicKey) rsaKeys.getPublic(),
                (java.security.interfaces.RSAPrivateKey) rsaKeys.getPrivate()));
        String[] parts = rsaToken.split("\\.");
        String header = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"ML-DSA-44\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        String relabelled = header + "." + parts[1] + "." + parts[2];
        assertThrows(SignatureVerificationException.class,
                () -> JWT.require(algorithm("ML-DSA-44")).build().verify(relabelled));
    }

    @Test
    public void shouldThrowWhenTheKeyProviderIsNull() {
        assertThrows(IllegalArgumentException.class, () -> Algorithm.MLDSA44((MLDSAKeyProvider) null));
        assertThrows(IllegalArgumentException.class, () -> Algorithm.MLDSA65((MLDSAKeyProvider) null));
        assertThrows(IllegalArgumentException.class, () -> Algorithm.MLDSA87((MLDSAKeyProvider) null));
        assertThrows(IllegalArgumentException.class, () -> Algorithm.MLDSA44(null, null));
        assertThrows(IllegalArgumentException.class, () -> Algorithm.MLDSA65(null, null));
        assertThrows(IllegalArgumentException.class, () -> Algorithm.MLDSA87(null, null));
    }

    @Test
    public void shouldFailWhenAKeyIsMissing() {
        for (String set : SETS) {
            Algorithm verifyOnly = algorithm(set, keys.get(set).getPublic(), null);
            SignatureGenerationException signing = assertThrows(SignatureGenerationException.class,
                    () -> JWT.create().sign(verifyOnly));
            assertThat(signing.getCause(), is(instanceOf(IllegalStateException.class)));

            String token = JWT.create().sign(algorithm(set));
            Algorithm signOnly = algorithm(set, null, keys.get(set).getPrivate());
            SignatureVerificationException verifying = assertThrows(SignatureVerificationException.class,
                    () -> signOnly.verify(JWT.decode(token)));
            assertThat(verifying.getCause(), is(instanceOf(IllegalStateException.class)));
        }
    }

    @Test
    public void shouldUseTheKeyProviderAndItsKeyId() {
        final KeyPair pair = keys.get("ML-DSA-65");
        MLDSAKeyProvider provider = new MLDSAKeyProvider() {
            @Override
            public PublicKey getPublicKeyById(String keyId) {
                return "my-key".equals(keyId) ? pair.getPublic() : null;
            }

            @Override
            public PrivateKey getPrivateKey() {
                return pair.getPrivate();
            }

            @Override
            public String getPrivateKeyId() {
                return "my-key";
            }
        };
        Algorithm algorithm = Algorithm.MLDSA65(provider);
        assertThat(algorithm.getSigningKeyId(), is("my-key"));
        String token = JWT.create().withIssuer("auth0").sign(algorithm);
        assertThat(JWT.decode(token).getKeyId(), is("my-key"));
        assertThat(JWT.require(algorithm).build().verify(token), is(notNullValue()));

        String withoutKid = JWT.create().withIssuer("auth0").sign(algorithm("ML-DSA-65"));
        assertThrows(SignatureVerificationException.class, () -> algorithm.verify(JWT.decode(withoutKid)));
    }

    @Test
    public void shouldProduceDifferentTokensForDifferentKeys() {
        String a = JWT.create().withIssuer("auth0").sign(algorithm("ML-DSA-44"));
        String b = JWT.create().withIssuer("auth0").sign(
                algorithm("ML-DSA-44", null, otherKeys.get("ML-DSA-44").getPrivate()));
        assertThat(a.split("\\.")[2], is(not(b.split("\\.")[2])));
    }

    @Test
    public void shouldFailCleanlyWhenNoProviderImplementsMlDsa() {
        Security.removeProvider(bcProvider.getName());
        try {
            boolean nativeSupport = true;
            try {
                Signature.getInstance("ML-DSA-65");
            } catch (NoSuchAlgorithmException e) {
                nativeSupport = false;
            }
            Assume.assumeFalse("this JVM implements ML-DSA itself", nativeSupport);

            SignatureGenerationException e = assertThrows(SignatureGenerationException.class,
                    () -> JWT.create().sign(algorithm("ML-DSA-65")));
            assertThat(e.getCause(), is(instanceOf(NoSuchAlgorithmException.class)));
        } finally {
            Security.insertProviderAt(bcProvider, 1);
        }
    }
}
