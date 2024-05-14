package org.hyperledger.identus.pollux.sdjwt

import zio.*
import zio.test.*
import org.hyperledger.identus.pollux.sdjwt.*
import org.hyperledger.identus.shared.crypto.*

import java.security.KeyPairGenerator
import java.util.Base64

val ISSUER_KEY = IssuerPrivateKey.fromPem(
  """-----BEGIN PRIVATE KEY-----
    |MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgUr2bNKuBPOrAaxsR
    |nbSH6hIhmNTxSGXshDSUD1a1y7ihRANCAARvbx3gzBkyPDz7TQIbjF+ef1IsxUwz
    |X1KWpmlVv+421F7+c1sLqGk4HUuoVeN8iOoAcE547pJhUEJyf5Asc6pP
    |-----END PRIVATE KEY-----
    |""".stripMargin
)
val ISSUER_KEY1 = IssuerPrivateKey.fromPem(
  """-----BEGIN PRIVATE KEY-----
    |kh0+W08hda6NpaytvEeyGdwjPwgJOfXmihEcAvztt5c=
    |-----END PRIVATE KEY-----""".stripMargin
)

val ISSUER_KEY_PUBLIC = IssuerPublicKey.fromPem(
  """-----BEGIN PUBLIC KEY-----
    |MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEb28d4MwZMjw8+00CG4xfnn9SLMVM
    |M19SlqZpVb/uNtRe/nNbC6hpOB1LqFXjfIjqAHBOeO6SYVBCcn+QLHOqTw==
    |-----END PUBLIC KEY-----
    |""".stripMargin
)

val HOLDER_KEY = HolderPrivateKey.fromPem(
  """-----BEGIN PRIVATE KEY-----
    |MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg5K5SCos8zf9zRemG
    |GUl6yfok+/NiiryNZsvANWMhF+KhRANCAARMIARHX1m+7c4cXiPhbi99JWgcg/Ug
    |uKUOWzu8J4Z6Z2cY4llm2TEBh1VilUOIW0iIq7FX7nnAhOreI0/Rdh2U
    |-----END PRIVATE KEY-----
    |""".stripMargin
)

val HOLDER_KEY_JWK_PUBLIC = HolderPublicKey.fromJWT(
  """{
    |  "kty": "EC",
    |  "crv": "P-256",
    |  "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
    |  "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
    |}""".stripMargin
)

val CLAIMS =
  """{
    |  "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
    |  "iss": "https://example.com/issuer",
    |  "iat": 1683000000,
    |  "exp": 1883000000,
    |  "address": {
    |    "street_address": "Schulstr. 12",
    |    "locality": "Schulpforta",
    |    "region": "Sachsen-Anhalt",
    |    "country": "DE"
    |  }
    |}""".stripMargin

val CLAIMS_PRESENTED =
  """{
    |  "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
    |  "iss": "https://example.com/issuer",
    |  "iat": 1683000000,
    |  "exp": 1883000000,
    |  "address": {
    |    "region": "Sachsen-Anhalt",
    |    "country": "DE"
    |  }
    |}""".stripMargin

val FAlSE_CLAIMS_PRESENTED =
  """{
    |  "sub": "6c5c0a49-b589-431d-bae7-219122a9ec2c",
    |  "iss": "https://example.com/issuer",
    |  "iat": 1683000000,
    |  "exp": 1883000000,
    |  "address": {
    |    "region": "Sachsen-Anhalt",
    |    "country": "PT"
    |  }
    |}""".stripMargin

object SDJWTSpec extends ZIOSpecDefault {

  override def spec = suite("SDJWTRawSpec")(
    test("issue credential") {
      val credential = SDJWT.issueCredential(ISSUER_KEY, CLAIMS, HOLDER_KEY_JWK_PUBLIC, "ES256")
      assertTrue(!credential.value.isEmpty())
    },
    test("make presentation") {
      val credential = SDJWT.issueCredential(ISSUER_KEY, CLAIMS)
      val presentation = SDJWT.createPresentation(credential, CLAIMS_PRESENTED)

      assertTrue(!presentation.value.isEmpty())
    },
    test("verify presentation") {
      val credential = SDJWT.issueCredential(ISSUER_KEY, CLAIMS)
      val presentation = SDJWT.createPresentation(credential, CLAIMS_PRESENTED)
      val ret = SDJWT.verifyPresentation(ISSUER_KEY_PUBLIC, presentation, CLAIMS_PRESENTED)
      assertTrue(ret)
    },
    test("fail to verify false claimes presentation") {
      val credential = SDJWT.issueCredential(ISSUER_KEY, CLAIMS)
      val presentation = SDJWT.createPresentation(credential, CLAIMS_PRESENTED)
      val ret = SDJWT.verifyPresentation(ISSUER_KEY_PUBLIC, presentation, FAlSE_CLAIMS_PRESENTED)
      assertTrue(!ret)
    },
    // binding
    test("make presentation with holder binding") {
      val credential = SDJWT.issueCredential(ISSUER_KEY, CLAIMS)
      val presentation = SDJWT.createPresentation(
        credential,
        CLAIMS_PRESENTED,
        "nonce123456789",
        "https://verifyr.example.org",
        HOLDER_KEY
      )
      assertTrue(!presentation.value.isEmpty())
    },
    test("verify presentation with holder binding") {
      val credential = SDJWT.issueCredential(ISSUER_KEY, CLAIMS)
      val presentation = SDJWT.createPresentation(
        credential,
        CLAIMS_PRESENTED,
        "nonce123456789",
        "https://verifyr.example.org",
        HOLDER_KEY
      )
      println(presentation.value)
      val ret = SDJWT.verifyPresentation(ISSUER_KEY_PUBLIC, presentation, FAlSE_CLAIMS_PRESENTED)
      assertTrue(!ret)
    },
    test("fail to verify presentation with holder binding") {
      val credential = SDJWT.issueCredential(ISSUER_KEY, CLAIMS)
      val presentation = SDJWT.createPresentation(
        credential,
        CLAIMS_PRESENTED,
        "nonce123456789",
        "https://verifyr.example.org",
        HOLDER_KEY
      )
      println(presentation.value)
      val ret = SDJWT.verifyPresentation(ISSUER_KEY_PUBLIC, presentation, FAlSE_CLAIMS_PRESENTED)
      assertTrue(!ret)
    },
    test("issue credential with generated") {
//      val ed25519KeyPair = KmpEd25519KeyOps.generateKeyPair
//      val privateKey = ed25519KeyPair.privateKey.getEncoded  // not working

      val keyPairGenerator = KeyPairGenerator.getInstance("Ed25519")
      val keyPair = keyPairGenerator.generateKeyPair()
      val privateKey = keyPair.getPrivate // works

      val keyPemFormat = SDJWT.privateKeyToPem(privateKey.getEncoded)
      val ISSUER_KEY444 = IssuerPrivateKey.fromPem(keyPemFormat)
      val credential = SDJWT.issueCredential(ISSUER_KEY444, CLAIMS, HOLDER_KEY_JWK_PUBLIC, "EdDSA")
      println("**********************")
      println(credential.value)
      println("**********************")

      assertTrue(!credential.value.isEmpty())
    },
  )

}
