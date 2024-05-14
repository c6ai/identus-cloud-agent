package org.hyperledger.identus.pollux.sdjwt

import sdjwtwrapper.*

opaque type IssuerPublicKey = String
object IssuerPublicKey {
  def fromPem(pemKey: String): IssuerPublicKey = pemKey
  extension (pemKey: IssuerPublicKey)
    def value: String = pemKey
    def pem: String = pemKey
}

opaque type IssuerPrivateKey = String
object IssuerPrivateKey {
  def fromPem(pemKey: String): IssuerPrivateKey = pemKey
  // def makeNew = {
  //   // val pr = org.hyperledger.identus.shared.crypto.Apollo.default.ed25519.generateKeyPair
  // }
  extension (keyPem: IssuerPrivateKey)
    def value: String = keyPem
    def encodingKey(algorithm: String): sdjwtwrapper.EncodingKeyValue = algorithm match {
      case "ES256" => sdjwtwrapper.EncodingKeyValue.Companion.fromEcPem(keyPem.value)
      case "EdDSA" => sdjwtwrapper.EncodingKeyValue.Companion.fromEdPem(keyPem.value)
      case _       => throw new IllegalArgumentException(s"Unsupported algorithm: $algorithm")
    }

}

opaque type HolderPublicKey = String
object HolderPublicKey {
  def fromJWT(jwtString: String): HolderPublicKey = jwtString
  extension (jwtString: HolderPublicKey)
    def value: String = jwtString
    def jwt: JwkValue = JwkValue.apply(jwtString)
}

opaque type HolderPrivateKey = String
object HolderPrivateKey {
  def fromPem(pemKey: String): HolderPrivateKey = pemKey
  // def makeNew = {
  //   // val pr = org.hyperledger.identus.shared.crypto.Apollo.default.ed25519.generateKeyPair
  // }
  extension (keyPem: HolderPrivateKey)
    def value: String = keyPem
    def encodingKey(algorithm: String): sdjwtwrapper.EncodingKeyValue = algorithm match {
      case "ES256" => sdjwtwrapper.EncodingKeyValue.Companion.fromEcPem(keyPem.value)
      case "EdDSA" => sdjwtwrapper.EncodingKeyValue.Companion.fromEdPem(keyPem.value)
      case _       => throw new IllegalArgumentException(s"Unsupported algorithm: $algorithm")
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
    val issuer = new SdjwtIssuerWrapper(issueKey.encodingKey(signAlg), signAlg) // null)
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
      holderKey.encodingKey("ES256"), // holder_key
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

  // TODO move to apollo

  def privateKeyToPem(encodedPrivateKey: Array[Byte]): String = {
    import java.util.Base64
    val base64Encoded = Base64.getEncoder.encodeToString(encodedPrivateKey)
    val pemHeader = "-----BEGIN PRIVATE KEY-----\n"
    val pemFooter = "\n-----END PRIVATE KEY-----"
    val pemBody = base64Encoded.grouped(64).mkString("\n") // Split into lines of 64 characters
    println("******************************************************************************")
    println(pemHeader + pemBody + pemFooter)
    println("******************************************************************************")

    pemHeader + pemBody + pemFooter
  }
}
