package org.wiremock.extension.jwt;

import com.auth0.jwt.algorithms.Algorithm;
import com.github.tomakehurst.wiremock.common.Metadata;
import com.github.tomakehurst.wiremock.core.Admin;
import com.github.tomakehurst.wiremock.extension.GlobalSettingsListener;
import com.github.tomakehurst.wiremock.extension.Parameters;
import com.github.tomakehurst.wiremock.global.GlobalSettings;
import com.google.common.collect.ImmutableMap;
import org.apache.commons.lang3.RandomStringUtils;

import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

public class JwtSigningKeySettings implements GlobalSettingsListener {

    public static final String HS_256_SECRET = "hs256Secret";
    public static final String RS_256_PUBLIC_KEY_ID = "rs256PublicKeyId";
    public static final String RS_256_PUBLIC_KEY = "rs256PublicKey";
    public static final String RS_256_PRIVATE_KEY = "rs256PrivateKey";
    public static final String ES_256_PUBLIC_KEY_ID = "es256PublicKeyId";
    public static final String ES_256_PUBLIC_KEY = "es256PublicKey";
    public static final String ES_256_PRIVATE_KEY = "es256PrivateKey";

    private final Admin wireMockAdmin;

    private PemEncodedKeyPair rs256KeyPair;
    private PemEncodedKeyPair es256KeyPair;
    private Algorithm hs256Algorithm;
    private Algorithm rs256Algorithm;
    private Algorithm es256Algorithm;
    private String rs256PublicKeyId;
    private String es256PublicKeyId;

    public JwtSigningKeySettings(Admin wireMockAdmin) {
        this.wireMockAdmin = wireMockAdmin;
    }

    @Override
    public void afterGlobalSettingsUpdated(GlobalSettings oldSettings, GlobalSettings newSettings) {
        Parameters extendedSettings = newSettings.getExtended();

        if (extendedSettings != null && extendedSettings.containsKey("jwt")) {
            Metadata jwtSettings = extendedSettings.getMetadata("jwt");
            SecretValue hs256Secret = SecretValue.fromString(jwtSettings.getString(HS_256_SECRET));

            String rs256PublicKey = jwtSettings.getString(RS_256_PUBLIC_KEY);
            String rs256PrivateKey = jwtSettings.getString(RS_256_PRIVATE_KEY);
            rs256KeyPair = PemEncodedKeyPair.parse(rs256PublicKey, rs256PrivateKey);
            rs256PublicKeyId = jwtSettings.getString(RS_256_PUBLIC_KEY_ID);

            String es256PublicKey = jwtSettings.getString(ES_256_PUBLIC_KEY);
            String es256PrivateKey = jwtSettings.getString(ES_256_PRIVATE_KEY);
            es256KeyPair = PemEncodedKeyPair.parse(es256PublicKey, es256PrivateKey);
            es256PublicKeyId = jwtSettings.getString(ES_256_PUBLIC_KEY_ID);

            rs256Algorithm = Algorithm.RSA256((RSAPublicKey) rs256KeyPair.publicKey, (RSAPrivateKey) rs256KeyPair.privateKey);
            es256Algorithm = Algorithm.ECDSA256((ECPublicKey) es256KeyPair.publicKey, (ECPrivateKey) es256KeyPair.privateKey);
            hs256Algorithm = Algorithm.HMAC256(hs256Secret.value());
        }
    }

    public void initialise() {
        GlobalSettings existingSettings = wireMockAdmin.getGlobalSettings().getSettings();
        Parameters extendedSettings = existingSettings.getExtended();

        if (extendedSettings == null || !extendedSettings.containsKey("jwt")) {
            String publicKeyId = RandomStringUtils.randomAlphanumeric(30);
            PemEncodedKeyPair keyPair = PemEncodedKeyPair.generateRSA();
            String hs256Secret = RandomStringUtils.randomAlphanumeric(36);
            PemEncodedKeyPair es256KeyPar = PemEncodedKeyPair.generateEC();

            Parameters jwt = Parameters.from(ImmutableMap.of(
                    HS_256_SECRET, hs256Secret,
                    RS_256_PUBLIC_KEY_ID, publicKeyId,
                    RS_256_PUBLIC_KEY, keyPair.publicKeyPem(),
                    RS_256_PRIVATE_KEY, keyPair.privateKeyPem(),
                    ES_256_PUBLIC_KEY_ID, publicKeyId,
                    ES_256_PUBLIC_KEY, es256KeyPar.publicKeyPem(),
                    ES_256_PRIVATE_KEY, es256KeyPar.privateKeyPem()
            ));

            GlobalSettings newSettings = GlobalSettings.builder()
                    .fixedDelay(existingSettings.getFixedDelay())
                    .delayDistribution(existingSettings.getDelayDistribution())
                    .extended(
                            SettingsUtils.merge(
                                    existingSettings.getExtended(),
                                    Parameters.one("jwt", jwt)
                            )
                    )
                    .build();

            wireMockAdmin.updateGlobalSettings(newSettings);
        }
    }

    public PemEncodedKeyPair getRs256KeyPair() {
        return rs256KeyPair;
    }

    public Algorithm getHs256Algorithm() {
        return hs256Algorithm;
    }

    public Algorithm getRs256Algorithm() {
        return rs256Algorithm;
    }

    public Algorithm getEs256Algorithm() {
        return es256Algorithm;
    }

    public String getRs256PublicKeyId() {
        return rs256PublicKeyId;
    }

    public String getEs256PublicKeyId() {
        return es256PublicKeyId;
    }

    @Override
    public String getName() {
        return "jwt-signing-key-settings-listener";
    }

    @Override
    public void beforeGlobalSettingsUpdated(GlobalSettings oldSettings, GlobalSettings newSettings) {

    }

}
