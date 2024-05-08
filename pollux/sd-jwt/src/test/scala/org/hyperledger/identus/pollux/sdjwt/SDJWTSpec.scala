package org.hyperledger.identus.pollux.sdjwt

import sd_jwt_rs.*

import zio.*
import zio.test.*
import zio.test.Assertion.*
import org.hyperledger.identus.pollux.sdjwt.*

val ISSUER_KEY = SDJWTPrivateKey.fromPem(
  """-----BEGIN PRIVATE KEY-----
    |MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgUr2bNKuBPOrAaxsR
    |nbSH6hIhmNTxSGXshDSUD1a1y7ihRANCAARvbx3gzBkyPDz7TQIbjF+ef1IsxUwz
    |X1KWpmlVv+421F7+c1sLqGk4HUuoVeN8iOoAcE547pJhUEJyf5Asc6pP
    |-----END PRIVATE KEY-----
    |""".stripMargin
)

val ISSUER_KEY_PUBLIC = SDJWTPublicKey.fromPem(
  """-----BEGIN PUBLIC KEY-----
  MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEb28d4MwZMjw8+00CG4xfnn9SLMVM
  M19SlqZpVb/uNtRe/nNbC6hpOB1LqFXjfIjqAHBOeO6SYVBCcn+QLHOqTw==
    -----END PUBLIC KEY-----
    |""".stripMargin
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
      val credential = SDJWT.issueCredential(ISSUER_KEY, CLAIMS)
      println("*******************************")
      println(credential.value)
      println("*******************************")
      assertTrue(!credential.value.isEmpty())
    },
    test("make presentation") {
      val credential = SDJWT.issueCredential(ISSUER_KEY, CLAIMS)
      val presentation = SDJWT.createPresentation(credential, CLAIMS_PRESENTED)
      assertTrue(!presentation.value.isEmpty())
    },
    test("verifie presentation") {
      val credential = SDJWT.issueCredential(ISSUER_KEY, CLAIMS)
      val presentation = SDJWT.createPresentation(credential, CLAIMS_PRESENTED)
      val ret = SDJWT.verifiePresentation(ISSUER_KEY_PUBLIC, presentation, CLAIMS_PRESENTED)
      assertTrue(ret)
    },
    test("fail to verifie false claimes presentation") {
      val credential = SDJWT.issueCredential(ISSUER_KEY, CLAIMS)
      val presentation = SDJWT.createPresentation(credential, CLAIMS_PRESENTED)
      val ret = SDJWT.verifiePresentation(ISSUER_KEY_PUBLIC, presentation, FAlSE_CLAIMS_PRESENTED)
      assertTrue(!ret)
    },
  )

}
