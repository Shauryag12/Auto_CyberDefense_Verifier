% Generated from MulVAL's kb/interaction_rules.P (GPL-3.0, Ou and Zhang).
% Each interaction_rule(Head :- Body, Desc) becomes a plain clause.

:- dynamic(inCompetent/1).
:- discontiguous(inCompetent/1).
:- dynamic(competent/1).
:- discontiguous(competent/1).
:- dynamic(clientProgram/2).
:- discontiguous(clientProgram/2).
:- dynamic(vulExists/3).
:- discontiguous(vulExists/3).
:- dynamic(vulProperty/3).
:- discontiguous(vulProperty/3).
:- dynamic(hacl/4).
:- discontiguous(hacl/4).
:- dynamic(attackerLocated/1).
:- discontiguous(attackerLocated/1).
:- dynamic(hasAccount/3).
:- discontiguous(hasAccount/3).
:- dynamic(networkServiceInfo/5).
:- discontiguous(networkServiceInfo/5).
:- dynamic(setuidProgramInfo/3).
:- discontiguous(setuidProgramInfo/3).
:- dynamic(nfsExportInfo/4).
:- discontiguous(nfsExportInfo/4).
:- dynamic(nfsMounted/5).
:- discontiguous(nfsMounted/5).
:- dynamic(localFileProtection/4).
:- discontiguous(localFileProtection/4).
:- dynamic(dependsOn/3).
:- discontiguous(dependsOn/3).
:- dynamic(installed/2).
:- discontiguous(installed/2).
:- dynamic(bugHyp/4).
:- discontiguous(bugHyp/4).
:- dynamic(isWebServer/1).
:- discontiguous(isWebServer/1).
:- table(execCode/2).
:- discontiguous(execCode/2).
:- table(netAccess/3).
:- discontiguous(netAccess/3).
:- table(canAccessHost/1).
:- discontiguous(canAccessHost/1).
:- table(canAccessFile/4).
:- discontiguous(canAccessFile/4).
:- table(accessFile/3).
:- discontiguous(accessFile/3).
:- table(principalCompromised/1).
:- discontiguous(principalCompromised/1).
:- table(vulExists/5).
:- discontiguous(vulExists/5).
:- table(logInService/3).
:- discontiguous(logInService/3).

advances(_, _).

execCode(A, B) :-
    principalCompromised(C),
    hasAccount(C, A, B),
    canAccessHost(A).
execCode(A, root) :-
    execCode(A, _),
    vulExists(A, _, _, localExploit, privEscalation).
execCode(A, B) :-
    vulExists(A, _, C, remoteExploit, privEscalation),
    networkServiceInfo(A, C, D, E, B),
    netAccess(A, D, E).
execCode(A, B) :-
    vulExists(A, _, C, remoteClient, privEscalation),
    hasAccount(D, A, B),
    accessMaliciousInput(A, D, C).
execCode(A, root) :-
    accessFile(A, write, _).
netAccess(A, B, C) :-
    execCode(D, _),
    advances(D, A),
    hacl(D, A, B, C).
netAccess(A, B, C) :-
    attackerLocated(D),
    hacl(D, A, B, C).
netAccess(A, _, _) :-
    attackerLocated(A).
canAccessHost(A) :-
    execCode(A, _).
canAccessHost(A) :-
    logInService(A, B, C),
    netAccess(A, B, C).
accessFile(A, B, C) :-
    execCode(A, D),
    canAccessFile(A, D, B, C).
principalCompromised(A) :-
    hasAccount(A, B, _),
    execCode(B, root).
principalCompromised(A) :-
    hasAccount(A, B, C),
    execCode(B, C).
logInService(A, B, C) :-
    networkServiceInfo(A, sshd, B, C, _).
logInService(A, B, C) :-
    networkServiceInfo(A, vpnService, B, C, _).
accessFile(A, B, C) :-
    nfsMounted(D, E, A, C, B),
    accessFile(D, B, E).
accessFile(A, B, C) :-
    nfsMounted(A, C, D, E, read),
    accessFile(D, B, E).
accessFile(A, B, C) :-
    execCode(D, _),
    nfsExportInfo(A, C, B, D),
    hacl(D, A, nfsProtocol, nfsPort).
canAccessFile(A, B, C, D) :-
    localFileProtection(A, B, C, D).
vulExists(A, B, C, D, E) :-
    vulExists(A, B, C),
    vulProperty(B, D, E).
vulExists(A, _, B, C, D) :-
    bugHyp(A, B, C, D).
vulExists(A, B, C, D, E) :-
    vulExists(A, B, F, D, E),
    dependsOn(A, C, F).
accessMaliciousInput(A, B, _) :-
    inCompetent(B),
    hacl(A, C, httpProtocol, httpPort),
    attackerLocated(C).
accessMaliciousInput(A, B, _) :-
    competent(B),
    hacl(A, C, httpProtocol, httpPort),
    attackerLocated(C).
accessMaliciousInput(A, B, _) :-
    inCompetent(B),
    isWebServer(C),
    hacl(A, C, httpProtocol, httpPort),
    execCode(C, _).
