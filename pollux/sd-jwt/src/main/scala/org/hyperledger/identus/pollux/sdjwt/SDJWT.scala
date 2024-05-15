package org.hyperledger.identus.pollux.sdjwt

import sdjwtwrapper.*
import org.hyperledger.identus.shared.crypto.*
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.util.PrivateKeyInfoFactory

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
}

opaque type IssuerPublicKey = String
object IssuerPublicKey {
  def fromPem(pemKey: String): IssuerPublicKey = pemKey
  extension (pemKey: IssuerPublicKey)
    def value: String = pemKey
    def pem: String = pemKey
}

opaque type IssuerPrivateKey = EncodingKeyValue
object IssuerPrivateKey {
  def fromEcPem(keyPem: String): IssuerPrivateKey = EncodingKeyValue.Companion.fromEcPem(keyPem)
  def fromEdPem(keyPem: String): IssuerPrivateKey = EncodingKeyValue.Companion.fromEdPem(keyPem)
  def apply(key: Ed25519PrivateKey): IssuerPrivateKey = {
    val privateKeyParameters = new Ed25519PrivateKeyParameters(key.getEncoded, 0)
    val privateKeyInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(privateKeyParameters)
    val pkcs8Bytes = privateKeyInfo.getEncoded()
    EncodingKeyValue.Companion.fromEdPem(Utils.privateKeyToPem(pkcs8Bytes))
  }
  // def apply(key: X25519PrivateKey): IssuerPrivateKey = {
  //   val privateKeyParameters = new X25519PrivateKeyParameters(key.getEncoded, 0)
  //   val privateKeyInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(privateKeyParameters)
  //   val pkcs8Bytes = privateKeyInfo.getEncoded()
  //   EncodingKeyValue.Companion.fromEdPem(Utils.privateKeyToPem(pkcs8Bytes))
  // }

  // def makeNew =
  extension (key: IssuerPrivateKey) {
    def value: EncodingKeyValue = key
  }

}

opaque type HolderPublicKey = String
object HolderPublicKey {
  def fromJWT(jwtString: String): HolderPublicKey = jwtString
  extension (jwtString: HolderPublicKey)
    def value: String = jwtString
    def jwt: JwkValue = JwkValue.apply(jwtString)
}

opaque type HolderPrivateKey = EncodingKeyValue
object HolderPrivateKey {
  def fromEcPem(keyPem: String): HolderPrivateKey = EncodingKeyValue.Companion.fromEcPem(keyPem)
  def fromEdPem(keyPem: String): HolderPrivateKey = EncodingKeyValue.Companion.fromEdPem(keyPem)
  def apply(key: Ed25519PrivateKey): HolderPrivateKey = {
    val privateKeyParameters = new Ed25519PrivateKeyParameters(key.getEncoded, 0)
    val privateKeyInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(privateKeyParameters)
    val pkcs8Bytes = privateKeyInfo.getEncoded()
    EncodingKeyValue.Companion.fromEdPem(Utils.privateKeyToPem(pkcs8Bytes))
  }
  // def makeNew = {
  //   // val pr = org.hyperledger.identus.shared.crypto.Apollo.default.ed25519.generateKeyPair
  // }
  extension (key: HolderPrivateKey) {
    def value: EncodingKeyValue = key
  }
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
  extension (c: PresentationJson) def value: String = c
}

object SDJWT {

  def issueCredential(
      issueKey: IssuerPrivateKey,
      claims: String,
      signAlg: String = "ES256"
  ): CredentialJson = issueCredential(issueKey, claims, None, signAlg)

  def issueCredential(
      issueKey: IssuerPrivateKey,
      claims: String,
      holderKey: HolderPublicKey,
      signAlg: String
  ): CredentialJson = issueCredential(issueKey, claims, Some(holderKey), signAlg)

  private def issueCredential(
      issueKey: IssuerPrivateKey,
      claims: String,
      holderKey: Option[HolderPublicKey],
      signAlg: String
  ): CredentialJson = {
    val issuer = new SdjwtIssuerWrapper(issueKey.value, signAlg) // null)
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
  ): PresentationJson = {
    val holder = SdjwtHolderWrapper(sdjwt.value, SdjwtSerializationFormat.JSON)
    val presentation = holder.createPresentation(
      claimsToDisclose,
      null, // nonce
      null, // aud
      null, // holder_key
      null, // sign_alg
    )
    PresentationJson(presentation)
  }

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
      null, // sign_alg
    )
    PresentationJson(presentation)
  }

  def verifyPresentation(key: IssuerPublicKey, presentation: PresentationJson, claims: String) = {
    val verifier = SdjwtVerifierWrapper(
      presentation.value, // sd_jwt_presentation
      key.pem, // public_key
      null, // expected_aud
      null, // expected_nonce
      SdjwtSerializationFormat.JSON // serialization_format
    )
    val result: Boolean = verifier.verify(claims)
    result
  }
}
