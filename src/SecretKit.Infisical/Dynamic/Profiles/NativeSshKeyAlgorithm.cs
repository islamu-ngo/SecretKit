namespace SecretKit.Infisical.Dynamic;

/// <summary>Closed native SSH key-generation algorithm selection; no key is generated locally.</summary>
public enum NativeSshKeyAlgorithm { /** <summary>2048-bit RSA.</summary> */ Rsa2048, /** <summary>4096-bit RSA.</summary> */ Rsa4096, /** <summary>prime256v1 elliptic curve.</summary> */ EcPrime256v1, /** <summary>secp384r1 elliptic curve.</summary> */ EcSecp384r1, /** <summary>Ed25519.</summary> */ Ed25519 }
