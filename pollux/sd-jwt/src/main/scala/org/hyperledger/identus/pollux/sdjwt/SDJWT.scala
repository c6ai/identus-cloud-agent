package org.hyperledger.identus.pollux.sdjwt

import sdjwtwrapper.*
import org.hyperledger.identus.shared.crypto.*
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.util.PrivateKeyInfoFactory
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.util.SubjectPublicKeyInfoFactory
import scala.util.Try
import scala.util.Failure
import scala.util.Success
import zio.json.*
import java.util.Base64
// TODO move to apollo
private[sdjwt] object Utils {

  def privateKeyToPem(encodedPrivateKey: Array[Byte]): String = {
    import java.util.Base64
    val base64Encoded = Base64.getEncoder.encodeToString(encodedPrivateKey)
    val pemHeader = "-----BEGIN PRIVATE KEY-----"
    val pemFooter = "-----END PRIVATE KEY-----"
    val pemBody = base64Encoded.grouped(64).mkString("\n") // Split into lines of 64 characters
    pemHeader + "\n" + pemBody + "\n" + pemFooter
  }

  def publicKeyToPem(encodedPublicKey: Array[Byte]): String = {
    import java.util.Base64
    val base64Encoded = Base64.getEncoder.encodeToString(encodedPublicKey)
    val pemHeader = "-----BEGIN PUBLIC KEY-----"
    val pemFooter = "-----END PUBLIC KEY-----"
    val pemBody = base64Encoded.grouped(64).mkString("\n") // Split into lines of 64 characters
    pemHeader + "\n" + pemBody + "\n" + pemFooter
  }
}

opaque type IssuerPublicKey = String
object IssuerPublicKey {
  def fromPem(keyPem: String): IssuerPublicKey = keyPem

  def apply(key: Ed25519PublicKey): IssuerPublicKey = {
    val publicKeyParameters = new Ed25519PublicKeyParameters(key.getEncoded, 0)
    val publicKeyInfo = SubjectPublicKeyInfoFactory.createSubjectPublicKeyInfo(publicKeyParameters)
    val pkcs8Bytes = publicKeyInfo.getEncoded()
    val data = Utils.publicKeyToPem(pkcs8Bytes)
    fromPem(data)
  }
  extension (pemKey: IssuerPublicKey)
    def value: String = pemKey
    def pem: String = pemKey
}

// Note about signAlg supported in json web token 9.2.0
// HS256 // HMAC using SHA-256
// HS384 // HMAC using SHA-384
// HS512 // HMAC using SHA-512
// ES256 // ECDSA using SHA-256
// ES384 // ECDSA using SHA-384
// RS256 // RSASSA-PKCS1-v1_5 using SHA-256
// RS384 // RSASSA-PKCS1-v1_5 using SHA-384
// RS512 // RSASSA-PKCS1-v1_5 using SHA-512
// PS256 // RSASSA-PSS using SHA-256
// PS384 // RSASSA-PSS using SHA-384
// PS512 // RSASSA-PSS using SHA-512
// EdDSA // Edwards-curve Digital Signature Algorithm (EdDSA)

case class IssuerPrivateKey(value: EncodingKeyValue, signAlg: String)
object IssuerPrivateKey {

  def fromEcPem(keyPem: String): IssuerPrivateKey =
    IssuerPrivateKey(EncodingKeyValue.Companion.fromEcPem(keyPem), "ES256")
  def fromEdPem(keyPem: String): IssuerPrivateKey =
    IssuerPrivateKey(EncodingKeyValue.Companion.fromEdPem(keyPem), "EdDSA")
  def apply(key: Ed25519PrivateKey): IssuerPrivateKey = {
    val privateKeyParameters = new Ed25519PrivateKeyParameters(key.getEncoded, 0)
    val privateKeyInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(privateKeyParameters)
    val pkcs8Bytes = privateKeyInfo.getEncoded()
    val data = Utils.privateKeyToPem(pkcs8Bytes)
    fromEdPem(data)
  }
  // def apply(key: X25519PrivateKey): IssuerPrivateKey = {
  //   val privateKeyParameters = new X25519PrivateKeyParameters(key.getEncoded, 0)
  //   val privateKeyInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(privateKeyParameters)
  //   val pkcs8Bytes = privateKeyInfo.getEncoded()
  //   EncodingKeyValue.Companion.fromEdPem(Utils.privateKeyToPem(pkcs8Bytes))
  // }
}

opaque type HolderPublicKey = String
object HolderPublicKey {
  def fromJWT(jwtString: String): HolderPublicKey = jwtString
  def apply(key: Ed25519PublicKey) = {
    val x = java.util.Base64.getUrlEncoder.withoutPadding().encodeToString(key.getEncoded)
    HolderPublicKey.fromJWT(s"""{"kty":"OKP","crv":"Ed25519","x":"$x"}""")
  }
  extension (jwtString: HolderPublicKey)
    def value: String = jwtString
    def jwt: JwkValue = JwkValue.apply(jwtString)
}

case class HolderPrivateKey(value: EncodingKeyValue, signAlg: String)
object HolderPrivateKey {

  def fromEcPem(keyPem: String): HolderPrivateKey =
    HolderPrivateKey(EncodingKeyValue.Companion.fromEcPem(keyPem), "ES256")
  def fromEdPem(keyPem: String): HolderPrivateKey =
    HolderPrivateKey(EncodingKeyValue.Companion.fromEdPem(keyPem), "EdDSA")
  def apply(key: Ed25519PrivateKey): HolderPrivateKey = {
    val privateKeyParameters = new Ed25519PrivateKeyParameters(key.getEncoded, 0)
    val privateKeyInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(privateKeyParameters)
    val pkcs8Bytes = privateKeyInfo.getEncoded()
    val data = Utils.privateKeyToPem(pkcs8Bytes)
    fromEdPem(data)
  }
  // def apply(key: X25519PrivateKey): HolderPrivateKey = {
  //   val privateKeyParameters = new X25519PrivateKeyParameters(key.getEncoded, 0)
  //   val privateKeyInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(privateKeyParameters)
  //   val pkcs8Bytes = privateKeyInfo.getEncoded()
  //   EncodingKeyValue.Companion.fromEdPem(Utils.privateKeyToPem(pkcs8Bytes))
  // }
}

opaque type CredentialJson = String
object CredentialJson {
  def apply(value: String): CredentialJson = value
  extension (c: CredentialJson)
    def value: String = c
    //
}

opaque type PresentationJson = String
object PresentationJson {
  def apply(value: String): PresentationJson = value
  extension (c: PresentationJson) {
    def value: String = c

    private def asJsonObject: Either[String, ast.Json.Obj] = c
      .fromJson[ast.Json]
      .map(_.asObject)
      .flatMap {
        case None          => Left("PresentationJson must the a Json Object")
        case Some(jsonObj) => Right(jsonObj)
      }
    def payload: Either[String, String] =
      asJsonObject.flatMap {
        _.get("payload") match
          case None => Left("PresentationJson must have the field 'payload'")
          case Some(ast.Json.Str(payload)) =>
            Right(
              String(
                Base64.getDecoder().decode(payload) // TODO make it safe
              )
            )
          case Some(_) => Left("PresentationJson must have the field 'payload' as a Base64 String")
      }
    def iss: Either[String, String] =
      payload.flatMap {
        _.fromJson[ast.Json]
          .map(_.asObject)
          .flatMap {
            case None => Left("The payload in PresentationJson must the a Json Object")
            case Some(jsonObj) =>
              jsonObj.get("iss") match
                case None                    => Left("The payload in PresentationJson must have the field 'iss'")
                case Some(ast.Json.Str(iss)) => Right(iss)
                case Some(_)                 => Left("PresentationJson must have the field 'iss' as a String")
          }
      }
  }
}

object SDJWT {
  given encoder: JsonEncoder[String | Int] = new JsonEncoder[String | Int] {
    override def unsafeEncode(b: String | Int, indent: Option[Int], out: zio.json.internal.Write): Unit = {
      b match {
        case obj: String => JsonEncoder.string.unsafeEncode(obj, indent, out)
        case obj: Int    => JsonEncoder.int.unsafeEncode(obj, indent, out)
      }
    }
  }
  def issueCredential(
      issueKey: IssuerPrivateKey,
      claims: String,
  ): CredentialJson = issueCredential(issueKey, claims, None)

  def issueCredential(
      issueKey: IssuerPrivateKey,
      claimsMap: Map[String, String],
  ): CredentialJson = {
    val claims = claimsMap ++
      Map("sub" -> "did:example:holder", "iss" -> "did:example:issuer", "iat" -> 1683000000, "exp" -> 1883000000)
    issueCredential(issueKey, claims.toJson, None)
  }

//  def issueCredentialWithIssuerDid(
//      issueKey: IssuerPrivateKey,
//      claims: String
//  ): CredentialJson = {
////    claims.toJson
////    val claims = claimsMap ++
////      Map("sub" -> subjectDid, "iss" -> issuerDid, "iat" -> 1683000000, "exp" -> 1883000000)
//    issueCredential(issueKey, claims.toJson, None)
//  }

  def issueCredential(
      issueKey: IssuerPrivateKey,
      claims: String,
      holderKey: HolderPublicKey,
  ): CredentialJson = issueCredential(issueKey, claims, Some(holderKey))

  private def issueCredential(
      issueKey: IssuerPrivateKey,
      claims: String,
      holderKey: Option[HolderPublicKey]
  ): CredentialJson = {
    val issuer = new SdjwtIssuerWrapper(issueKey.value, issueKey.signAlg) // null)
    val sdjwt = issuer.issueSdJwtAllLevel(
      claims, // user_claims
      holderKey.map(_.jwt).orNull, // holder_key
      false, // add_decoy_claims
      SdjwtSerializationFormat.JSON // COMPACT // serialization_format
    )
    CredentialJson(sdjwt)
  }

  def createPresentation(
      sdjwt: CredentialJson,
      claimsToDisclose: String,
      // signAlg: String // FIXME
  ): PresentationJson = {
    val holder = SdjwtHolderWrapper(sdjwt.value, SdjwtSerializationFormat.JSON)
    val presentation = holder.createPresentation(
      claimsToDisclose,
      null, // nonce
      null, // aud
      null, // holder_key
      null, // signAlg, // sign_alg
    )
    PresentationJson(presentation)
  }

  /** Create a presentation with challenge
    *
    * @param sdjwt
    * @param claimsToDisclose
    * @param nonce
    * @param aud
    * @param holderKey
    * @return
    *   A presentation
    */
  def createPresentation(
      sdjwt: CredentialJson,
      claimsToDisclose: String,
      nonce: String,
      aud: String,
      holderKey: HolderPrivateKey
  ): PresentationJson = {
    val holder = SdjwtHolderWrapper(sdjwt.value, SdjwtSerializationFormat.JSON)
    val presentation = holder.createPresentation(
      claimsToDisclose,
      nonce, // nonce
      aud, // aud
      holderKey.value, // encodingKey("ES256"), // holder_key
      holderKey.signAlg, // null, // sign_alg
    )
    PresentationJson(presentation)
  }

  sealed trait ValidationResult
  case object Valid extends ValidationResult
  sealed trait Invalid extends ValidationResult
  case object InvalidSignature extends Invalid { def error = "Fail due to invalid input: InvalidSignature" }
  case object InvalidClaims extends Invalid { def error = "Fail to Veridy the claims" }
  case class InvalidError(error: String) extends Invalid

  def verifyPresentation(
      key: IssuerPublicKey,
      presentation: PresentationJson,
      claims: String
  ): ValidationResult = {
    Try {
      val verifier = SdjwtVerifierWrapper(
        presentation.value, // sd_jwt_presentation
        key.pem, // public_key
        null, // expected_aud
        null, // expected_nonce
        SdjwtSerializationFormat.JSON // serialization_format
      )
      verifier.verify(claims)
    } match {
      case Failure(ex: SdjwtException.Unspecified) if ex.getMessage() == "invalid input: InvalidSignature" =>
        InvalidSignature
      case Failure(ex)    => InvalidError(ex.getMessage())
      case Success(true)  => Valid
      case Success(false) => InvalidClaims
    }
  }

  /** Verify Presentation with challenge
    *
    * @param key
    * @param presentation
    * @param claims
    * @param expectedNonce
    *   the presentation challenge
    * @param expectedAud
    * @return
    *   the result of the verification
    */
  def verifyPresentation(
      key: IssuerPublicKey,
      presentation: PresentationJson,
      claims: String,
      expectedNonce: String,
      expectedAud: String,
      // holderKey: HolderPrivateKey
  ): ValidationResult = {
    Try {
      val verifier = SdjwtVerifierWrapper(
        presentation.value, // sd_jwt_presentation
        key.pem, // public_key
        expectedAud, // expected_aud
        expectedNonce, // expected_nonce
        SdjwtSerializationFormat.JSON // serialization_format
      )
      verifier.verify(claims)
    } match {
      case Failure(ex: SdjwtException.Unspecified) if ex.getMessage() == "invalid input: InvalidSignature" =>
        InvalidSignature
      case Failure(ex)           => InvalidError(ex.getMessage())
      case Success(presentation) => Valid
    }
  }
}
