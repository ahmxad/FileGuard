using System.Reflection;
using NUnit.Framework;

namespace FileGuard.Tests
{
    public class CompatibilityTests
    {
        [Test]
        public void Program_targets_the_runtime_that_ships_with_Windows_7()
        {
            Assert.That(Assembly.Load("FileGuard").ImageRuntimeVersion, Is.EqualTo("v2.0.50727"));
        }
    }
}
