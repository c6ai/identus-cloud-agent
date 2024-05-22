package org.hyperledger.identus.pollux.sdjwt

import zio.*
import zio.test.*
import zio.test.Assertion.*
import org.hyperledger.identus.pollux.sdjwt.*
import org.hyperledger.identus.shared.crypto.*

import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import java.security.SecureRandom

def ISSUER_KEY = IssuerPrivateKey.fromEcPem(
  """-----BEGIN PRIVATE KEY-----
    |MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgUr2bNKuBPOrAaxsR
    |nbSH6hIhmNTxSGXshDSUD1a1y7ihRANCAARvbx3gzBkyPDz7TQIbjF+ef1IsxUwz
    |X1KWpmlVv+421F7+c1sLqGk4HUuoVeN8iOoAcE547pJhUEJyf5Asc6pP
    |-----END PRIVATE KEY-----
    |""".stripMargin
)
def ISSUER_KEY1 = IssuerPrivateKey.fromEcPem(
  """-----BEGIN PRIVATE KEY-----
    |kh0+W08hda6NpaytvEeyGdwjPwgJOfXmihEcAvztt5c=
    |-----END PRIVATE KEY-----""".stripMargin
)

def ISSUER_KEY_PUBLIC = IssuerPublicKey.fromPem(
  """-----BEGIN PUBLIC KEY-----
    |MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEb28d4MwZMjw8+00CG4xfnn9SLMVM
    |M19SlqZpVb/uNtRe/nNbC6hpOB1LqFXjfIjqAHBOeO6SYVBCcn+QLHOqTw==
    |-----END PUBLIC KEY-----
    |""".stripMargin
)

def HOLDER_KEY = HolderPrivateKey.fromEcPem(
  """-----BEGIN PRIVATE KEY-----
    |MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg5K5SCos8zf9zRemG
    |GUl6yfok+/NiiryNZsvANWMhF+KhRANCAARMIARHX1m+7c4cXiPhbi99JWgcg/Ug
    |uKUOWzu8J4Z6Z2cY4llm2TEBh1VilUOIW0iIq7FX7nnAhOreI0/Rdh2U
    |-----END PRIVATE KEY-----
    |""".stripMargin
)

def HOLDER_KEY_JWK_PUBLIC = HolderPublicKey.fromJWT(
  """{
    |  "kty": "EC",
    |  "crv": "P-256",
    |  "x": "TCAER19Zvu3OHF4j4W4vfSVoHIP1ILilDls7vCeGemc",
    |  "y": "ZxjiWWbZMQGHVWKVQ4hbSIirsVfuecCE6t4jT9F2HZQ"
    |}""".stripMargin
)

def CLAIMS =
  """{
    |  "sub": "did:example:holder",
    |  "iss": "did:example:issuer",
    |  "iat": 1683000000,
    |  "exp": 1883000000,
    |  "address": {
    |    "street_address": "Schulstr. 12",
    |    "locality": "Schulpforta",
    |    "region": "Sachsen-Anhalt",
    |    "country": "DE"
    |  }
    |}""".stripMargin

def CLAIMS_PRESENTED =
  """{
    |  "sub": "did:example:holder",
    |  "iss": "did:example:issuer",
    |  "iat": 1683000000,
    |  "exp": 1883000000,
    |  "address": {
    |    "region": "Sachsen-Anhalt",
    |    "country": "DE"
    |  }
    |}""".stripMargin

def FAlSE_CLAIMS_PRESENTED =
  """{
    |  "sub": "did:example:holder",
    |  "iss": "did:example:issuer",
    |  "iat": 1683000000,
    |  "exp": 1883000000,
    |  "address": {
    |    "region": "Sachsen-Anhalt",
    |    "country": "PT"
    |  }
    |}""".stripMargin

object SDJWTSpec extends ZIOSpecDefault {

  def ttt = {
    val generator = Ed25519KeyPairGenerator()
    generator.init(Ed25519KeyGenerationParameters(SecureRandom()))
    val pair = generator.generateKeyPair()

    val privateKey = (pair.getPrivate().asInstanceOf[Ed25519PrivateKeyParameters])
    // publicKey = KMMEdPublicKey((pair.public as Ed25519PublicKeyParameters).encoded)
    privateKey
  }

  override def spec = suite("SDJWTRawSpec")(
    test("issue credential") {
      val credential = SDJWT.issueCredential(ISSUER_KEY, CLAIMS, HOLDER_KEY_JWK_PUBLIC)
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
      assertTrue(ret == SDJWT.Valid)
    },
    test("fail to verify false claimes presentation") {
      val credential = SDJWT.issueCredential(ISSUER_KEY, CLAIMS)
      val presentation = SDJWT.createPresentation(credential, CLAIMS_PRESENTED)
      val ret = SDJWT.verifyPresentation(ISSUER_KEY_PUBLIC, presentation, FAlSE_CLAIMS_PRESENTED)
      assertTrue(ret == SDJWT.InvalidClaims)
    },
    // presentation challenge
    test("make presentation with holder presentation challenge") {
      val credential = SDJWT.issueCredential(ISSUER_KEY, CLAIMS, HOLDER_KEY_JWK_PUBLIC)
      val presentation = SDJWT.createPresentation(
        credential,
        CLAIMS_PRESENTED,
        "nonce123456789",
        "did:example:verifier",
        HOLDER_KEY
      )
      assert(presentation.value)(isNonEmptyString)
      // Assertion { TestArrow.make[PresentationJson, String] { a => TestTrace.succeed(a.value) } >>> isEmptyString.arrow }
    },
    test("verify presentation with holder presentation challenge") {
      val credential = SDJWT.issueCredential(ISSUER_KEY, CLAIMS, HOLDER_KEY_JWK_PUBLIC)
      val presentation = SDJWT.createPresentation(
        credential,
        CLAIMS_PRESENTED,
        "nonce123456789",
        "did:example:verifier",
        HOLDER_KEY
      )
      val ret = SDJWT.verifyPresentation(
        key = ISSUER_KEY_PUBLIC,
        presentation = presentation,
        claims = CLAIMS_PRESENTED,
        expectedNonce = "nonce123456789",
        expectedAud = "did:example:verifier",
      )
      assertTrue(ret == SDJWT.Valid)
    },
    test("fail to verify presentation with holder presentation challenge") {
      val credential = SDJWT.issueCredential(ISSUER_KEY, CLAIMS)
      val presentation = SDJWT.createPresentation(
        sdjwt = credential,
        claimsToDisclose = CLAIMS_PRESENTED,
        nonce = "nonce123456789",
        aud = "did:example:verifier",
        holderKey = HOLDER_KEY
      )
      val ret = SDJWT.verifyPresentation(
        ISSUER_KEY_PUBLIC,
        presentation,
        FAlSE_CLAIMS_PRESENTED,
      )
      assertTrue(ret == SDJWT.InvalidClaims)
    },
    test("IssuerPrivateKey from a key type ED25519") {
      val ed25519KeyPair = KmpEd25519KeyOps.generateKeyPair
      IssuerPrivateKey(ed25519KeyPair.privateKey) // doesn't throw exceptions
      IssuerPublicKey(ed25519KeyPair.publicKey) // doesn't throw exceptions
      assertTrue(true)
    },
    test("HolderPrivateKey from a key type ED25519") {
      val ed25519KeyPair = KmpEd25519KeyOps.generateKeyPair
      HolderPrivateKey(ed25519KeyPair.privateKey) // doesn't throw exceptions
      assertTrue(true)
    },
    // test("IssuerPrivateKey from a key type X25519") {
    //   // X25519 uses Edwards Digital Signature Algorithm
    //   val x25519KeyPair = KmpX25519KeyOps.generateKeyPair
    //   val privateKey = x25519KeyPair.privateKey
    //   IssuerPrivateKey(privateKey) // doesn't throw exceptions
    //   assertTrue(true)
    // }
    test("Flow with key type ED25519 no presentation challenge") {
      val ed25519KeyPair = KmpEd25519KeyOps.generateKeyPair
      val issuerKey = IssuerPrivateKey(ed25519KeyPair.privateKey)
      val issuerPublicKey = IssuerPublicKey(ed25519KeyPair.publicKey)

      val credential = SDJWT.issueCredential(issuerKey, CLAIMS)
      val presentation = SDJWT.createPresentation(credential, CLAIMS_PRESENTED)
      val ret = SDJWT.verifyPresentation(issuerPublicKey, presentation, CLAIMS_PRESENTED)
      assertTrue(ret == SDJWT.Valid)
    },
    test("Flow with key type ED25519 with presentation challenge") {
      val ed25519KeyPair = KmpEd25519KeyOps.generateKeyPair
      val privateKey = ed25519KeyPair.privateKey
      val issuerKey = IssuerPrivateKey(privateKey)
      val issuerPublicKey = IssuerPublicKey(ed25519KeyPair.publicKey)

      val holderEd25519KeyPair = KmpEd25519KeyOps.generateKeyPair
      val holderKey = HolderPrivateKey(holderEd25519KeyPair.privateKey)
      val holderKeyPublic = HolderPublicKey(holderEd25519KeyPair.publicKey)
      val credential = SDJWT.issueCredential(issuerKey, CLAIMS, holderKeyPublic)

      val presentation = SDJWT.createPresentation(
        sdjwt = credential,
        claimsToDisclose = CLAIMS_PRESENTED,
        nonce = "nonce123456789",
        aud = "did:example:verifier",
        holderKey = holderKey
      )
      val ret = SDJWT.verifyPresentation(
        key = issuerPublicKey,
        presentation = presentation,
        claims = CLAIMS_PRESENTED,
        expectedNonce = "nonce123456789",
        expectedAud = "did:example:verifier"
      )
      assertTrue(ret == SDJWT.Valid)
    },
    test("Flow with key type ED25519 with presentation challenge fail") {
      val ed25519KeyPair = KmpEd25519KeyOps.generateKeyPair
      val privateKey = ed25519KeyPair.privateKey
      val issuerKey = IssuerPrivateKey(privateKey)
      val issuerPublicKey = IssuerPublicKey(ed25519KeyPair.publicKey)

      val holderEd25519KeyPair = KmpEd25519KeyOps.generateKeyPair
      // val holderKey = HolderPrivateKey(holderEd25519KeyPair.privateKey)
      val holderKeyPublic = HolderPublicKey(holderEd25519KeyPair.publicKey)
      val credential = SDJWT.issueCredential(issuerKey, CLAIMS, holderKeyPublic)

      val failHolderEd25519KeyPair = KmpEd25519KeyOps.generateKeyPair
      val failHolderKey = HolderPrivateKey(failHolderEd25519KeyPair.privateKey)

      val presentation = SDJWT.createPresentation(
        sdjwt = credential,
        claimsToDisclose = CLAIMS_PRESENTED,
        nonce = "nonce123456789",
        aud = "did:example:verifier",
        holderKey = failHolderKey
      )
      val ret = SDJWT.verifyPresentation(
        key = issuerPublicKey,
        presentation = presentation,
        claims = CLAIMS_PRESENTED,
        expectedNonce = "nonce123456789",
        expectedAud = "did:example:verifier"
      )
      assertTrue(ret == SDJWT.InvalidSignature)
    },
    // methods
    test("get iss field from PresentationJson") {
      val ed25519KeyPair = KmpEd25519KeyOps.generateKeyPair
      val issuerKey = IssuerPrivateKey(ed25519KeyPair.privateKey)
      val issuerPublicKey = IssuerPublicKey(ed25519KeyPair.publicKey)

      val credential = SDJWT.issueCredential(issuerKey, CLAIMS)
      val presentation = SDJWT.createPresentation(credential, CLAIMS_PRESENTED)
      // val ret = SDJWT.verifyPresentation(issuerPublicKey, presentation, CLAIMS_PRESENTED)
      assert(presentation.iss)(isRight(equalTo("did:example:issuer")))
    },
  )

}
