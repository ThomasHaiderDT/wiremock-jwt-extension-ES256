package org.wiremock.extension.jwt;

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static com.github.tomakehurst.wiremock.common.Exceptions.uncheck;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.*;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.interfaces.Claim;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.auth0.jwt.interfaces.JWTVerifier;
import com.github.tomakehurst.wiremock.common.Metadata;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import com.github.tomakehurst.wiremock.extension.Parameters;
import com.github.tomakehurst.wiremock.global.GlobalSettings;
import com.github.tomakehurst.wiremock.junit5.WireMockExtension;
import org.apache.commons.lang3.RandomStringUtils;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.util.Date;
import java.util.Map;

public class JwtHelperAcceptanceTestES256 {

  JWTVerifier es256JwtVerifier;
  PemEncodedKeyPair es256KeyPair = PemEncodedKeyPair.generateEC();
  PemEncodedKeyPair rsa256KeyPair = PemEncodedKeyPair.generateRSA();

  String publicKeyId = RandomStringUtils.randomAlphanumeric(30);

  String url = "/jwt";

  String hs256Secret;
  String rs256PrivateKey;
  String rs256PublicKey;

  HttpClient client;

  @RegisterExtension
  static WireMockExtension wm =
          WireMockExtension.newInstance()
                  .options(WireMockConfiguration.options().extensions(new JwtExtensionFactory()))
                  .build();

  @BeforeEach
  void init() {
    Metadata jwtMetadata =
            wm.getGlobalSettings()
                    .getSettings()
                    .getExtended()
                    .getMetadata("jwt");
    hs256Secret = jwtMetadata.getString("hs256Secret");
    rs256PrivateKey =  jwtMetadata.getString("rs256PrivateKey");
    rs256PublicKey =  jwtMetadata.getString("rs256PublicKey");

    Algorithm es256 = Algorithm.ECDSA256((ECPublicKey) es256KeyPair.publicKey, (ECPrivateKey) es256KeyPair.privateKey);
    es256JwtVerifier = JWT.require(es256).build();

    client = HttpClient.newBuilder().build();
  }

  @Test
  void produces_a_JWT_with_custom_claims_using_ES256() {
    wm.updateGlobalSettings(
            GlobalSettings.builder()
                    .extended(
                            Parameters.from(
                                    Map.of(
                                            "jwt",
                                            Map.of(
                                                    "es256PrivateKey",
                                                    es256KeyPair.privateKeyPem(),
                                                    "es256PublicKey",
                                                    es256KeyPair.publicKeyPem(),
                                                    "es256PublicKeyId",
                                                    publicKeyId,
                                                    "rs256PrivateKey",
                                                    rsa256KeyPair.privateKeyPem(),
                                                    "rs256PublicKey",
                                                    rsa256KeyPair.publicKeyPem(),
                                                    "rs256PublicKeyId",
                                                    publicKeyId,
                                                    "hs256Secret",
                                                    hs256Secret))))
                    .build());

    DecodedJWT decodedJwt =
            verifyEs256AndDecodeForTemplate(
                    "{{jwt alg='ES256' sub='superuser' isAdmin=true quota=23 score=0.96 email='superuser@example.wiremock.io'}}");

    assertThat(decodedJwt.getSubject(), is("superuser"));
    Map<String, Claim> claims = decodedJwt.getClaims();

    assertThat(claims.get("isAdmin").asBoolean(), is(true));
    assertThat(claims.get("quota").asInt(), is(23));
    assertThat(claims.get("score").asDouble(), is(0.96));
    assertThat(claims.get("email").asString(), is("superuser@example.wiremock.io"));
  }

  @Test
  void fails_verification_with_invalid_token() {
    String invalidToken = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0ZXN0In0.invalidsignature";

    Assertions.assertThrows(
            com.auth0.jwt.exceptions.SignatureVerificationException.class,
            () -> es256JwtVerifier.verify(invalidToken));
  }

  @Test
  void fails_verification_with_expired_token() {
    String expiredToken = JWT.create()
            .withClaim("sub", "test")
            .withExpiresAt(new Date(System.currentTimeMillis() - 1000)) // Expired 1 second ago
            .sign(Algorithm.ECDSA256((ECPublicKey) es256KeyPair.publicKey, (ECPrivateKey) es256KeyPair.privateKey));

    Assertions.assertThrows(
            com.auth0.jwt.exceptions.TokenExpiredException.class,
            () -> es256JwtVerifier.verify(expiredToken));
  }

  @Test
  void fails_verification_with_malformed_token() {
    String malformedToken = "malformed.token";

    Assertions.assertThrows(
            com.auth0.jwt.exceptions.JWTDecodeException.class,
            () -> es256JwtVerifier.verify(malformedToken));
  }

  private DecodedJWT verifyEs256AndDecodeForTemplate(String template) {
    String data = getForTemplate(template);
    return es256JwtVerifier.verify(data);
  }

  private String getForTemplate(String template) {
    wm.stubFor(get(url).willReturn(ok(template).withTransformers("response-template")));

    URI fullUrl = URI.create(wm.baseUrl() + url);
    HttpResponse<String> response =
            uncheck(
                    () ->
                            client.send(
                                    HttpRequest.newBuilder(fullUrl).GET().build(),
                                    HttpResponse.BodyHandlers.ofString()),
                    HttpResponse.class);

    String data = response.body();
    System.out.println("data: " + data);

    assert response.statusCode() == 200;
    return data;
  }
}
