// Extension points of the state model for objects of assemblies that
// Gvx.Sentry does not reference, such as runsc/boot's network stack
// creator.

namespace Gvx.Sentry.StateModel;

/// <summary>Lets other assemblies add models of their objects to Sentry saves and loads.</summary>
public static class StateModelHooks
{
    /// <summary>Returns the model of a live object of another assembly, or null if it has none.</summary>
    public static Func<ModelSaver, object, object?>? ExternalModel { get; set; }

    /// <summary>Returns the live object of a model of another assembly, or null if it has none.</summary>
    public static Func<ModelLoader, object, object?>? ExternalLive { get; set; }

    /// <summary>Returns the vfsfd model of a file description implementation of another assembly, or null.</summary>
    public static Func<ModelSaver, Vfs.FileDescriptionImpl, Sentry.Vfs.FileDescription?>? ExternalFileDescription { get; set; }

    /// <summary>The model of a live object that a Go interface holds by pointer.</summary>
    public static object? Iface(ModelSaver s, object? live) => s.Iface(live);

    /// <summary>The live object of a model that a Go interface holds.</summary>
    public static object? Live(ModelLoader l, object? model) => ModelLoad.Iface(l, model);
}
