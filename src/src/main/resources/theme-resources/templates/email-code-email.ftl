<#import "template.ftl" as layout>
<#import "field.ftl" as field>
<#import "buttons.ftl" as buttons>
<#import "social-providers.ftl" as identityProviders>
<@layout.registrationLayout displayMessage=!messagesPerField.existsError('email'); section>
<!-- template: email-code-email.ftl -->

    <#if section = "header">
        ${msg("emailCodeEmailTitle")}
    <#elseif section = "form">
        <div id="kc-form">
            <div id="kc-form-wrapper">
                <form id="kc-email-code-email-form" class="${properties.kcFormClass!}" onsubmit="login.disabled = true; return true;" action="${url.loginAction}" method="post">
                    <#if emailCodeFixedEmail??>
                        <input type="hidden" name="email" value="">
                    <#else>
                        <@field.input name="email" label=msg("emailCodeEmailLabel") value=emailCodeEmail autofocus=true autocomplete="email" />
                    </#if>
                    <@buttons.actionGroup>
                        <@buttons.button id="kc-login" name="login" label="emailCodeContinue" />
                    </@buttons.actionGroup>
                </form>
            </div>
        </div>
    <#elseif section = "socialProviders">
        <#if social.providers?? && social.providers?has_content>
            <@identityProviders.show social=social />
        </#if>
    </#if>

</@layout.registrationLayout>
