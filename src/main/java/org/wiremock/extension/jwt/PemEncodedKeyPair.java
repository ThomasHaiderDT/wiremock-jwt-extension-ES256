package org.wiremock.extension.jwt;

import com.github.tomakehurst.wiremock.common.Exceptions;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.security.*;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.Objects;

public class PemEncodedKeyPair {

    // RSA PEM headers
    public static final String BEGIN_RSA_PRIVATE_KEY = "-----BEGIN RSA PRIVATE KEY-----\n";
    public static final String END_RSA_PRIVATE_KEY = "\n-----END RSA PRIVATE KEY-----\n";
    public static final String BEGIN_RSA_PUBLIC_KEY = "-----BEGIN RSA PUBLIC KEY-----\n";
    public static final String END_RSA_PUBLIC_KEY = "\n-----END RSA PUBLIC KEY-----\n";

    // EC PEM headers
    public static final String BEGIN_EC_PRIVATE_KEY = "-----BEGIN PRIVATE KEY-----\n";
    public static final String END_EC_PRIVATE_KEY = "\n-----END PRIVATE KEY-----\n";
    public static final String BEGIN_EC_PUBLIC_KEY = "-----BEGIN PUBLIC KEY-----\n";
    public static final String END_EC_PUBLIC_KEY = "\n-----END PUBLIC KEY-----\n";
    private static final Logger log = LoggerFactory.getLogger(PemEncodedKeyPair.class);

    public final PublicKey publicKey;
    public final PrivateKey privateKey;

    private PemEncodedKeyPair(PublicKey publicKey, PrivateKey privateKey) {
        this.publicKey = publicKey;
        this.privateKey = privateKey;
    }

    public static PemEncodedKeyPair generateRSA() {
        KeyPairGenerator kpg = Exceptions.uncheck(() -> KeyPairGenerator.getInstance("RSA"), KeyPairGenerator.class);
        kpg.initialize(2048);
        KeyPair keyPair = kpg.generateKeyPair();
        return new PemEncodedKeyPair(keyPair.getPublic(), keyPair.getPrivate());
    }

    public static PemEncodedKeyPair generateEC() {
        KeyPairGenerator kpg = Exceptions.uncheck(() -> KeyPairGenerator.getInstance("EC"), KeyPairGenerator.class);
        try {
            kpg.initialize(new ECGenParameterSpec("secp256r1")); // P-256 curve
        } catch (InvalidAlgorithmParameterException err) {
            System.out.println(err.getMessage());
        }
        KeyPair keyPair = kpg.generateKeyPair();
        return new PemEncodedKeyPair(keyPair.getPublic(), keyPair.getPrivate());
    }

    public static PemEncodedKeyPair parse(String publicKeyPemText, String privateKeyPemText) {
        Base64.Decoder base64Decoder = Base64.getDecoder();

        try {
            if (publicKeyPemText.contains(BEGIN_RSA_PUBLIC_KEY)) {
                return parseRSA(publicKeyPemText, privateKeyPemText, base64Decoder);
            } else if (publicKeyPemText.contains(BEGIN_EC_PUBLIC_KEY)) {
                return parseEC(publicKeyPemText, privateKeyPemText, base64Decoder);
            } else {
                throw new IllegalArgumentException("Unsupported key format");
            }
        } catch (Exception e) {
            throw new RuntimeException("Failed to parse key pair", e);
        }
    }

    private static PemEncodedKeyPair parseRSA(String publicKeyPemText, String privateKeyPemText, Base64.Decoder base64Decoder) throws Exception {
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");

        String rawPublicKey = publicKeyPemText.replace(BEGIN_RSA_PUBLIC_KEY, "").replace(END_RSA_PUBLIC_KEY, "");
        String rawPrivateKey = privateKeyPemText.replace(BEGIN_RSA_PRIVATE_KEY, "").replace(END_RSA_PRIVATE_KEY, "");

        X509EncodedKeySpec publicSpec = new X509EncodedKeySpec(base64Decoder.decode(rawPublicKey));
        PKCS8EncodedKeySpec privateSpec = new PKCS8EncodedKeySpec(base64Decoder.decode(rawPrivateKey));

        PublicKey publicKey = keyFactory.generatePublic(publicSpec);
        PrivateKey privateKey = keyFactory.generatePrivate(privateSpec);

        return new PemEncodedKeyPair(publicKey, privateKey);
    }

    private static PemEncodedKeyPair parseEC(String publicKeyPemText, String privateKeyPemText, Base64.Decoder base64Decoder) throws Exception {
        KeyFactory keyFactory = KeyFactory.getInstance("EC");

        String rawPublicKey = publicKeyPemText.replace(BEGIN_EC_PUBLIC_KEY, "").replace(END_EC_PUBLIC_KEY, "");
        String rawPrivateKey = privateKeyPemText.replace(BEGIN_EC_PRIVATE_KEY, "").replace(END_EC_PRIVATE_KEY, "");

        X509EncodedKeySpec publicSpec = new X509EncodedKeySpec(base64Decoder.decode(rawPublicKey));
        PKCS8EncodedKeySpec privateSpec = new PKCS8EncodedKeySpec(base64Decoder.decode(rawPrivateKey));

        PublicKey publicKey = keyFactory.generatePublic(publicSpec);
        PrivateKey privateKey = keyFactory.generatePrivate(privateSpec);

        return new PemEncodedKeyPair(publicKey, privateKey);
    }

    public String privateKeyPem() {
        Base64.Encoder encoder = Base64.getEncoder();
        if (privateKey instanceof RSAPrivateKey) {
            return BEGIN_RSA_PRIVATE_KEY +
                    encoder.encodeToString(privateKey.getEncoded()) +
                    END_RSA_PRIVATE_KEY;
        } else if (privateKey instanceof ECPrivateKey) {
            return BEGIN_EC_PRIVATE_KEY +
                    encoder.encodeToString(privateKey.getEncoded()) +
                    END_EC_PRIVATE_KEY;
        }
        throw new IllegalArgumentException("Unsupported private key type");
    }

    public String publicKeyPem() {
        Base64.Encoder encoder = Base64.getEncoder();
        if (publicKey instanceof RSAPublicKey) {
            return BEGIN_RSA_PUBLIC_KEY +
                    encoder.encodeToString(publicKey.getEncoded()) +
                    END_RSA_PUBLIC_KEY;
        } else if (publicKey instanceof ECPublicKey) {
            return BEGIN_EC_PUBLIC_KEY +
                    encoder.encodeToString(publicKey.getEncoded()) +
                    END_EC_PUBLIC_KEY;
        }
        throw new IllegalArgumentException("Unsupported public key type");
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        PemEncodedKeyPair keyPair = (PemEncodedKeyPair) o;
        return publicKey.equals(keyPair.publicKey) &&
                privateKey.equals(keyPair.privateKey);
    }

    @Override
    public int hashCode() {
        return Objects.hash(publicKey, privateKey);
    }
}
