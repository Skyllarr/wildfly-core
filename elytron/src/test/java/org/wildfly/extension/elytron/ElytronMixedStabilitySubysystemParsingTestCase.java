package org.wildfly.extension.elytron;

import mockit.Mock;
import org.jboss.as.model.test.ModelTestUtils;
import org.jboss.as.subsystem.test.AbstractSubsystemSchemaTest;
import org.jboss.as.subsystem.test.AbstractSubsystemTest;
import org.jboss.as.version.Stability;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameters;
import org.mockito.Matchers;
import org.mockito.Mockito;

import mockit.MockUp;

import java.io.IOException;
import java.security.Security;
import java.util.EnumSet;
import java.util.regex.Matcher;

import static jakarta.security.auth.message.config.AuthConfigFactory.DEFAULT_FACTORY_SECURITY_PROPERTY;
import static org.mockito.ArgumentMatchers.anyString;

@RunWith(Parameterized.class)
public class ElytronMixedStabilitySubysystemParsingTestCase extends AbstractSubsystemSchemaTest<ElytronSubsystemSchema> {

    @BeforeClass
    public static void transferSystemProperty() {
        String value = System.getProperty(DEFAULT_FACTORY_SECURITY_PROPERTY);
        if (value != null) {
            String securityValue = Security.getProperty(DEFAULT_FACTORY_SECURITY_PROPERTY);
            if (securityValue == null) {
                Security.setProperty(DEFAULT_FACTORY_SECURITY_PROPERTY, value);
            }
        }

    }

    private static void mockGetFileName() {
        Class<?> classToMock;
        try {
            classToMock = Class.forName("org.jboss.as.subsystem.test.AbstractSubsystemTest", true, AbstractSubsystemTest.class.getClassLoader());
        } catch (ClassNotFoundException e) {
            throw new NoClassDefFoundError(e.getMessage());
        }
        new MockUp<Object>(classToMock) {
            @Mock
            private String readResource(String name) throws IOException {
                String uri = ElytronSubsystemSchema.CURRENT.get(Stability.DEFAULT).getNamespace().getUri();
                String version = uri.substring(uri.lastIndexOf(':') + 1);
                if (!name.contains(version + ".xml")) {
                    return ModelTestUtils.readResource(getClass(), name.replace("elytron", "legacy-elytron-subsystem"));
                } else {
                    return ModelTestUtils.readResource(getClass(), name.replace("elytron", "elytron-subsystem"));
                }

            }
        };
    }

    @Before
    public void mockFileName() {
//        String value = System.getProperty(DEFAULT_FACTORY_SECURITY_PROPERTY);
//        if (value != null) {
//            String securityValue = Security.getProperty(DEFAULT_FACTORY_SECURITY_PROPERTY);
//            if (securityValue == null) {
//                Security.setProperty(DEFAULT_FACTORY_SECURITY_PROPERTY, value);
//            }
//        }
//        if ()
        //Mockito.when(AbstractSubsystemTest.class.getResource(anyString())).then();
        mockGetFileName();
    }

    @Parameters(name = "{0}")
    public static Iterable<ElytronSubsystemSchema> parameters() {
        return EnumSet.allOf(ElytronSubsystemSchema.class);
    }

    public ElytronMixedStabilitySubysystemParsingTestCase(ElytronSubsystemSchema schema) {
        // mock the method that returns path to string for all except the current
        super(ElytronExtension.SUBSYSTEM_NAME, new ElytronExtension(), schema, ElytronSubsystemSchema.CURRENT.get(schema.getStability()));
    }

}
