using SecretKit.Core;
using SecretKit.Infisical;
using SecretKit.Testing.Infisical;

// Offline fixture using the portable reader; a real connection can create an Infisical scope.
using var reader = new InMemoryInfisicalSecretReader();
using var input = SecretMaterial.FromText("offline-demo-value");
var address = new InfisicalSecretAddress("demo-project", "development", "/", "DemoKey");
reader.Set(address, input);

using SecretRead secret = await reader.GetSecretAsync(new SecretReference(reader.Authority, address));
bool accepted = secret.Material.Use(static value => value.SequenceEqual("offline-demo-value"));
if (!accepted) throw new InvalidOperationException("Offline demonstration failed.");
Console.WriteLine("Secret consumed without exporting or printing its value.");
