package org.hyperledger.identus.pollux.sdjwt

import sd_jwt_rs.*

opaque type SDJWTPublicKey = String
object SDJWTPublicKey:
  def fromPem(pemKey: String): SDJWTPublicKey = pemKey
  extension (pemKey: SDJWTPublicKey)
    def value: String = pemKey
    def pem: String = pemKey

opaque type SDJWTPrivateKey = String
object SDJWTPrivateKey:
  def fromPem(pemKey: String): SDJWTPrivateKey = pemKey
  // def makeNew = {
  //   // val pr = org.hyperledger.identus.shared.crypto.Apollo.default.ed25519.generateKeyPair
  // }
  extension (keyPem: SDJWTPrivateKey)
    def value: String = keyPem
    def encodingKey = new sd_jwt_rs.EncodingKeyValue(keyPem.value)

opaque type SDJWTCredentialJson = String
object SDJWTCredentialJson:
  def apply(value: String): SDJWTCredentialJson = value
  extension (c: SDJWTCredentialJson)
    def value: String = c
    //

opaque type SDJWTPresentationJson = String
object SDJWTPresentationJson:
  def apply(value: String): SDJWTPresentationJson = value
  extension (c: SDJWTPresentationJson)
    def value: String = c
    //

object SDJWT {

  def issueCredential(key: SDJWTPrivateKey, claims: String): SDJWTCredentialJson = {
    val issuer = new SdjwtIssuerWrapper(key.encodingKey, "ES256") // null)
    val sdjwt = issuer.issueSdJwtAllLevel(
      claims, // user_claims
      null, // holder_key
      false, // add_decoy_claims
      SdjwtSerializationFormat.JSON // COMPACT // serialization_format
    )
    SDJWTCredentialJson(sdjwt)
  }
  def createPresentation(sdjwt: SDJWTCredentialJson, claimsToDisclose: String): SDJWTPresentationJson = {
    val holder = SdjwtHolderWrapper(sdjwt.value, SdjwtSerializationFormat.JSON)
    val presentation = holder.createPresentation(
      claimsToDisclose,
      null, // nonce
      null, // aud
      null, // holder_key
      null, // sign_alg
    )
    SDJWTPresentationJson(presentation)
  }

  def verifiePresentation(key: SDJWTPublicKey, presentation: SDJWTPresentationJson, claims: String) = {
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

  //FIXME
  def convertPrivateKeyToPEM(encodedKey: Array[Byte], algorithm: String): String = {
    import java.util.Base64
    import java.security.KeyFactory
    import java.security.spec.PKCS8EncodedKeySpec
    import java.security.PrivateKey

    val keySpec = new PKCS8EncodedKeySpec(encodedKey)
    val keyFactory = KeyFactory.getInstance(algorithm) // Use the passed algorithm
    val privateKey: PrivateKey = keyFactory.generatePrivate(keySpec)

    val encoded = Base64.getMimeEncoder.encodeToString(privateKey.getEncoded)
    val pemKey = s"-----BEGIN PRIVATE KEY-----\n${encoded.grouped(64).mkString("\n")}\n-----END PRIVATE KEY-----"
    pemKey
  }
}
