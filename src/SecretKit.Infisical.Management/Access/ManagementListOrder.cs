using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecretKit.Core;
using SecretKit.Infisical.Wire;

namespace SecretKit.Infisical.Management;

/// <summary>Native list ordering direction used in exact inventory intent.</summary>
public enum ManagementListOrder { /** <summary>Orders from lowest to highest native sort value.</summary> */ Ascending, /** <summary>Orders from highest to lowest native sort value.</summary> */ Descending }
