package org.wildfly.extension.elytron;

import org.jboss.as.controller.AttributeMarshallers;
import org.jboss.as.controller.AttributeParsers;
import org.jboss.as.controller.Feature;
import org.jboss.as.controller.PathElement;
import org.jboss.as.controller.PersistentResourceXMLDescription;
import org.jboss.as.controller.PersistentSubsystemSchema;
import org.jboss.as.controller.SubsystemSchema;
import org.jboss.as.controller.xml.VersionedNamespace;
import org.jboss.as.version.Stability;
import org.jboss.staxmapper.IntVersion;

import java.util.EnumSet;
import java.util.Map;

import static org.jboss.as.controller.PersistentResourceXMLDescription.builder;
import static org.jboss.as.controller.PersistentResourceXMLDescription.decorator;
import static org.wildfly.extension.elytron.ElytronDescriptionConstants.DIR_CONTEXTS;
import static org.wildfly.extension.elytron.ElytronDescriptionConstants.ENCRYPTION;
import static org.wildfly.extension.elytron.ElytronDescriptionConstants.EXPRESSION;
import static org.wildfly.extension.elytron.ElytronDescriptionConstants.EXPRESSION_RESOLVER;
import static org.wildfly.extension.elytron.ElytronDescriptionConstants.JASPI;
import static org.wildfly.extension.elytron.ElytronDescriptionConstants.JASPI_CONFIGURATION;
import static org.wildfly.extension.elytron.ElytronDescriptionConstants.PERMISSION_SETS;
import static org.wildfly.extension.elytron.ElytronDescriptionConstants.POLICY;
import static org.wildfly.extension.elytron.ElytronDescriptionConstants.SECURITY_DOMAIN;
import static org.wildfly.extension.elytron.ElytronDescriptionConstants.SECURITY_PROPERTY;
import static org.wildfly.extension.elytron.ElytronDescriptionConstants.VIRTUAL_SECURITY_DOMAIN;
import static org.wildfly.extension.elytron.PermissionMapperDefinitions.PERMISSIONS;

public enum ElytronSubsystemSchema implements PersistentSubsystemSchema<ElytronSubsystemSchema> {
    VERSION_1_0(1),
    VERSION_1_1(1,1),
    VERSION_1_2(1,2),
    VERSION_2_0(2),
    VERSION_3_0(3),
    VERSION_4_0(4),
    VERSION_5_0(5),
    VERSION_6_0(6),
    VERSION_7_0(7),
    VERSION_8_0(8),
    VERSION_9_0(9),
    VERSION_10_0(10),
    VERSION_11_0(11),
    VERSION_12_0(12),
    VERSION_13_0(13),
    VERSION_14_0(14),
    VERSION_15_0(15),
    VERSION_15_1(15,1),
    VERSION_16_0(16),
    VERSION_17_0(17),
    VERSION_18_0(18),
    VERSION_18_0_COMMUNITY(18, Stability.COMMUNITY),
    ;
    static final Map<Stability, ElytronSubsystemSchema> CURRENT = Feature.map(EnumSet.of(VERSION_18_0, VERSION_18_0_COMMUNITY));

    private final VersionedNamespace<IntVersion, ElytronSubsystemSchema> namespace;

    ElytronSubsystemSchema(int major) {
        this.namespace = SubsystemSchema.createSubsystemURN(ElytronExtension.SUBSYSTEM_NAME, new IntVersion(major));
    }

    ElytronSubsystemSchema(int major, int minor) {
        this.namespace = SubsystemSchema.createSubsystemURN(ElytronExtension.SUBSYSTEM_NAME, new IntVersion(major, minor));
    }

    ElytronSubsystemSchema(int major, Stability stability) {
        this.namespace = SubsystemSchema.createSubsystemURN(ElytronExtension.SUBSYSTEM_NAME, stability, new IntVersion(major));
    }

    @Override
    public VersionedNamespace<IntVersion, ElytronSubsystemSchema> getNamespace() {
        return this.namespace;
    }

    @Override
    public PersistentResourceXMLDescription getXMLDescription() {
        PersistentResourceXMLDescription.Factory factory = PersistentResourceXMLDescription.factory(this);
        PersistentResourceXMLDescription.Builder builder = factory.builder(ElytronExtension.SUBSYSTEM_PATH);
        builder
                .addAttribute(ElytronDefinition.DEFAULT_AUTHENTICATION_CONTEXT)
                .addAttribute(ElytronDefinition.INITIAL_PROVIDERS)
                .addAttribute(ElytronDefinition.FINAL_PROVIDERS)
                .addAttribute(ElytronDefinition.DISALLOWED_PROVIDERS)
                .addAttribute(ElytronDefinition.SECURITY_PROPERTIES, new AttributeParsers.PropertiesParser(null, SECURITY_PROPERTY, true), new AttributeMarshallers.PropertiesAttributeMarshaller(null, SECURITY_PROPERTY, true))
                .addAttribute(ElytronDefinition.REGISTER_JASPI_FACTORY)
                .addAttribute(ElytronDefinition.DEFAULT_SSL_CONTEXT)
                .addChild(new AuthenticationClientParser().parser_9_0)
                .addChild(new ProviderParser().parser)
                .addChild(new AuditLoggingParser().parser18_0)
                .addChild(domainParser)
                .addChild(new RealmParser().realmParser_18)
                .addChild(new CredentialSecurityFactoryParser().parser)
                .addChild(new MapperParser().getParser())
                .addChild(permissionSetParser)
                .addChild(new HttpParser().parser)
                .addChild(new SaslParser().parser)
                .addChild(new TlsParser().tlsParser_14_0)
                .addChild(new CredentialStoreParser().getCredentialStoresParser_13().build())
                .addChild(PersistentResourceXMLDescription.builder(
                                PathElement.pathElement(EXPRESSION, ENCRYPTION))
                        .setXmlElementName(EXPRESSION_RESOLVER)
                        .addAttribute(ExpressionResolverResourceDefinition.RESOLVERS)
                        .addAttribute(ExpressionResolverResourceDefinition.DEFAULT_RESOLVER)
                        .addAttribute(ExpressionResolverResourceDefinition.PREFIX)
                        .build()) // New
//                .addChild(new CredentialStoreParser().getCredentialStoresParser_13().build())
                .addChild(dirContextParser)
                .addChild(getPolicyParser())
                .addChild(jaspiConfigurationParser);
        return builder.build();
    }

    final PersistentResourceXMLDescription jaspiConfigurationParser = PersistentResourceXMLDescription.builder(PathElement.pathElement(JASPI_CONFIGURATION))
            .setXmlWrapperElement(JASPI)
            .addAttributes(JaspiDefinition.ATTRIBUTES)
            .build();

    final PersistentResourceXMLDescription securityDomainParser = PersistentResourceXMLDescription.builder(PathElement.pathElement(SECURITY_DOMAIN))
            .addAttribute(DomainDefinition.DEFAULT_REALM)
            .addAttribute(DomainDefinition.PERMISSION_MAPPER)
            .addAttribute(DomainDefinition.PRE_REALM_PRINCIPAL_TRANSFORMER)
            .addAttribute(DomainDefinition.POST_REALM_PRINCIPAL_TRANSFORMER)
            .addAttribute(DomainDefinition.PRINCIPAL_DECODER)
            .addAttribute(DomainDefinition.REALM_MAPPER)
            .addAttribute(DomainDefinition.ROLE_MAPPER)
            .addAttribute(DomainDefinition.TRUSTED_SECURITY_DOMAINS)
            .addAttribute(DomainDefinition.TRUSTED_VIRTUAL_SECURITY_DOMAINS) // new
            .addAttribute(DomainDefinition.OUTFLOW_ANONYMOUS)
            .addAttribute(DomainDefinition.OUTFLOW_SECURITY_DOMAINS)
            .addAttribute(DomainDefinition.SECURITY_EVENT_LISTENER)
            .addAttribute(DomainDefinition.REALMS)
            .addAttribute(DomainDefinition.EVIDENCE_DECODER)
            .addAttribute(DomainDefinition.ROLE_DECODER)
            .build();

    final PersistentResourceXMLDescription virtualSecurityDomainParser = PersistentResourceXMLDescription.builder(PathElement.pathElement(VIRTUAL_SECURITY_DOMAIN))
            .addAttribute(DomainDefinition.OUTFLOW_ANONYMOUS)
            .addAttribute(VirtualDomainDefinition.OUTFLOW_SECURITY_DOMAINS)
            .addAttribute(VirtualDomainDefinition.AUTH_METHOD)
            .build();

    final PersistentResourceXMLDescription dirContextParser = PersistentResourceXMLDescription.decorator(DIR_CONTEXTS)
            .addChild(builder(PathElement.pathElement(ElytronDescriptionConstants.DIR_CONTEXT))
                    .addAttributes(DirContextDefinition.ATTRIBUTES))
            .build();

    PersistentResourceXMLDescription getPolicyParser() {
        return PersistentResourceXMLDescription.builder(PathElement.pathElement(POLICY))
                .addAttribute(PolicyDefinitions.JaccPolicyDefinition.POLICY)
                .addAttribute(PolicyDefinitions.CustomPolicyDefinition.POLICY)
                .build();
    }

    final PersistentResourceXMLDescription domainParser = decorator(ElytronDescriptionConstants.SECURITY_DOMAINS)
            .addChild(securityDomainParser)
            .addChild(virtualSecurityDomainParser)
            .build();

    final PersistentResourceXMLDescription permissionSetParser = PersistentResourceXMLDescription.builder(PermissionSetDefinition.getPermissionSet().getPathElement())
            .setXmlWrapperElement(PERMISSION_SETS)
            .addAttribute(PERMISSIONS)
            .build();
}