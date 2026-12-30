package io.quarkusdroneshop.yata.domain;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;

import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import org.junit.jupiter.api.Test;

class ArchitectureTest {

    /** 判定は、通信、DB、外部コマンド、フレームワークを使わない。 */
    @Test
    void domainStaysPure() {
        noClasses().that().resideInAPackage("..yata.domain..").should().dependOnClassesThat()
                .resideInAnyPackage("..yata.infrastructure..", "io.quarkus..", "jakarta..", "java.sql..",
                        "java.net..", "java.nio.file..", "com.fasterxml..")
                .check(new ClassFileImporter().withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
                        .importPackages("io.quarkusdroneshop.yata"));
    }
}
