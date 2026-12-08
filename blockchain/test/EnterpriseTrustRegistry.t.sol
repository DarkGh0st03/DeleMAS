// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "../src/vendor/EthereumDIDRegistry.sol";
import "../src/EnterpriseTrustRegistry.sol";

contract TrustActor {
    function proposeSponsoredEnrollment(
        EnterpriseTrustRegistry trust,
        address sponsorIdentity,
        address agentIdentity
    ) external {
        trust.proposeSponsoredEnrollment(sponsorIdentity, agentIdentity);
    }

    function acceptSponsoredEnrollment(
        EnterpriseTrustRegistry trust,
        address agentIdentity
    ) external {
        trust.acceptSponsoredEnrollment(agentIdentity);
    }

    function suspendSponsoredAgent(
        EnterpriseTrustRegistry trust,
        address sponsorIdentity,
        address agentIdentity
    ) external {
        trust.suspendSponsoredAgent(sponsorIdentity, agentIdentity);
    }

    function revokeSponsoredAgent(
        EnterpriseTrustRegistry trust,
        address sponsorIdentity,
        address agentIdentity
    ) external {
        trust.revokeSponsoredAgent(sponsorIdentity, agentIdentity);
    }

    function enrollEnterpriseIdentity(
        EnterpriseTrustRegistry trust,
        address identity
    ) external {
        trust.enrollEnterpriseIdentity(identity);
    }

    function setTrustAnchor(
        EnterpriseTrustRegistry trust,
        address identity,
        bool enabled
    ) external {
        trust.setTrustAnchor(identity, enabled);
    }

    function changeDidOwner(
        EthereumDIDRegistry didRegistry,
        address identity,
        address newOwner
    ) external {
        didRegistry.changeOwner(identity, newOwner);
    }

    function cancelSponsoredEnrollment(
        EnterpriseTrustRegistry trust,
        address sponsorIdentity,
        address agentIdentity
    ) external {
        trust.cancelSponsoredEnrollment(sponsorIdentity, agentIdentity);
    }

    function beginGovernanceTransfer(
        EnterpriseTrustRegistry trust,
        address newGovernance
    ) external {
        trust.beginGovernanceTransfer(newGovernance);
    }

    function acceptGovernance(EnterpriseTrustRegistry trust) external {
        trust.acceptGovernance();
    }

    function suspendIdentity(EnterpriseTrustRegistry trust, address identity) external {
        trust.suspendIdentity(identity);
    }

    function reactivateIdentity(EnterpriseTrustRegistry trust, address identity) external {
        trust.reactivateIdentity(identity);
    }

    function revokeIdentity(EnterpriseTrustRegistry trust, address identity) external {
        trust.revokeIdentity(identity);
    }
}

contract EnterpriseTrustRegistryTest {
    EthereumDIDRegistry private didRegistry;
    EnterpriseTrustRegistry private trust;

    TrustActor private sponsor;
    TrustActor private agent;
    TrustActor private attacker;
    TrustActor private newSponsorController;

    function setUp() public {
        didRegistry = new EthereumDIDRegistry();
        trust = new EnterpriseTrustRegistry(
            address(didRegistry),
            address(this)
        );

        sponsor = new TrustActor();
        agent = new TrustActor();
        attacker = new TrustActor();
        newSponsorController = new TrustActor();
    }

    function testUnregisteredIdentityFailsClosed() public view {
        require(!trust.isEnrolled(address(agent)), "unexpected enrollment");
        require(!trust.isActive(address(agent)), "unexpected active state");
        require(!trust.isTrustAnchor(address(agent)), "unexpected trust anchor");
    }

    function testGovernanceCanEnrollAndAssignTrustAnchor() public {
        trust.enrollEnterpriseIdentity(address(sponsor));

        require(trust.isEnrolled(address(sponsor)), "not enrolled");
        require(trust.isActive(address(sponsor)), "not active");

        trust.setTrustAnchor(address(sponsor), true);

        require(
            trust.isTrustAnchor(address(sponsor)),
            "trust anchor not effective"
        );
    }

    function testNonGovernanceCannotEnrollOrAssignTrustAnchor() public {
        try attacker.enrollEnterpriseIdentity(trust, address(agent)) {
            revert("non-governance enrolled identity");
        } catch {}

        trust.enrollEnterpriseIdentity(address(agent));

        try attacker.setTrustAnchor(trust, address(agent), true) {
            revert("non-governance assigned trust anchor");
        } catch {}
    }

    function testSponsoredEnrollmentRequiresAgentControllerAcceptance() public {
        trust.enrollEnterpriseIdentity(address(sponsor));

        sponsor.proposeSponsoredEnrollment(
            trust,
            address(sponsor),
            address(agent)
        );

        require(
            !trust.isEnrolled(address(agent)),
            "proposal should not enroll agent"
        );

        try attacker.acceptSponsoredEnrollment(trust, address(agent)) {
            revert("non-controller accepted agent enrollment");
        } catch {}

        agent.acceptSponsoredEnrollment(trust, address(agent));

        EnterpriseTrustRegistry.IdentityRecord memory record =
            trust.getIdentity(address(agent));

        require(record.status == EnterpriseTrustRegistry.IdentityStatus.Active);
        require(record.sponsor == address(sponsor), "wrong sponsor");
        require(!record.trustAnchor, "sponsored agent became trust anchor");
    }

    function testSponsorCanSuspendAndGovernanceCanReactivateAgent() public {
        _enrollSponsoredAgent();

        sponsor.suspendSponsoredAgent(
            trust,
            address(sponsor),
            address(agent)
        );

        require(!trust.isActive(address(agent)), "agent still active");

        trust.reactivateIdentity(address(agent));

        require(trust.isActive(address(agent)), "agent not reactivated");
    }

    function testRevocationIsTerminalAndClearsTrustAnchor() public {
        trust.enrollEnterpriseIdentity(address(sponsor));
        trust.setTrustAnchor(address(sponsor), true);

        trust.revokeIdentity(address(sponsor));

        require(!trust.isActive(address(sponsor)), "revoked identity active");
        require(
            !trust.isTrustAnchor(address(sponsor)),
            "revoked identity still trusted as anchor"
        );

        try trust.reactivateIdentity(address(sponsor)) {
            revert("revoked identity was reactivated");
        } catch {}
    }

    function testRotatedDidControllerCanActForSponsorIdentity() public {
        trust.enrollEnterpriseIdentity(address(sponsor));

        sponsor.changeDidOwner(
            didRegistry,
            address(sponsor),
            address(newSponsorController)
        );

        try sponsor.proposeSponsoredEnrollment(
            trust,
            address(sponsor),
            address(agent)
        ) {
            revert("old DID controller retained authority");
        } catch {}

        newSponsorController.proposeSponsoredEnrollment(
            trust,
            address(sponsor),
            address(agent)
        );

        require(
            trust.pendingSponsor(address(agent)) == address(sponsor),
            "new controller could not sponsor agent"
        );
    }

    function testSponsoredAgentCanBeRevokedBySponsor() public {
        _enrollSponsoredAgent();

        sponsor.revokeSponsoredAgent(
            trust,
            address(sponsor),
            address(agent)
        );

        EnterpriseTrustRegistry.IdentityRecord memory record =
            trust.getIdentity(address(agent));

        require(record.status == EnterpriseTrustRegistry.IdentityStatus.Revoked);

        try trust.reactivateIdentity(address(agent)) {
            revert("sponsor-revoked agent was reactivated");
        } catch {}
    }

    function _enrollSponsoredAgent() internal {
        trust.enrollEnterpriseIdentity(address(sponsor));

        sponsor.proposeSponsoredEnrollment(
            trust,
            address(sponsor),
            address(agent)
        );

        agent.acceptSponsoredEnrollment(trust, address(agent));
    }

    function testGovernanceTransferRequiresAcceptanceByTheProposedAddress() public {
        trust.beginGovernanceTransfer(address(sponsor));

        require(trust.governance() == address(this), "transfer took effect before acceptance");
        require(trust.pendingGovernance() == address(sponsor), "pending governance not recorded");
        // The current governance keeps its authority until acceptance.
        trust.enrollEnterpriseIdentity(address(agent));

        try attacker.acceptGovernance(trust) {
            revert("non-pending address accepted governance");
        } catch {}

        sponsor.acceptGovernance(trust);

        require(trust.governance() == address(sponsor), "governance not transferred");
        require(trust.pendingGovernance() == address(0), "pending governance not cleared");

        try trust.enrollEnterpriseIdentity(address(attacker)) {
            revert("previous governance kept its authority");
        } catch {}
        sponsor.enrollEnterpriseIdentity(trust, address(attacker));
        require(trust.isEnrolled(address(attacker)), "new governance cannot act");

        try sponsor.acceptGovernance(trust) {
            revert("governance transfer accepted twice");
        } catch {}
    }

    function testGovernanceTransferRejectsOutsidersAndZeroAddress() public {
        try attacker.beginGovernanceTransfer(trust, address(attacker)) {
            revert("non-governance started a transfer");
        } catch {}
        try trust.beginGovernanceTransfer(address(0)) {
            revert("transfer to the zero address started");
        } catch {}
        require(trust.pendingGovernance() == address(0), "unexpected pending governance");

        // A new proposal replaces the previous candidate.
        trust.beginGovernanceTransfer(address(sponsor));
        trust.beginGovernanceTransfer(address(agent));
        try sponsor.acceptGovernance(trust) {
            revert("replaced candidate accepted governance");
        } catch {}
        agent.acceptGovernance(trust);
        require(trust.governance() == address(agent), "latest candidate not accepted");
    }

    function testSponsorCanCancelPendingEnrollment() public {
        trust.enrollEnterpriseIdentity(address(sponsor));
        sponsor.proposeSponsoredEnrollment(trust, address(sponsor), address(agent));

        sponsor.cancelSponsoredEnrollment(trust, address(sponsor), address(agent));

        require(trust.pendingSponsor(address(agent)) == address(0), "proposal not cleared");
        try agent.acceptSponsoredEnrollment(trust, address(agent)) {
            revert("cancelled enrollment was accepted");
        } catch {}
        require(!trust.isEnrolled(address(agent)), "cancelled agent enrolled");

        // A new proposal is possible after cancellation.
        sponsor.proposeSponsoredEnrollment(trust, address(sponsor), address(agent));
        agent.acceptSponsoredEnrollment(trust, address(agent));
        require(trust.isActive(address(agent)), "re-proposed agent not enrolled");
    }

    function testCancelSponsoredEnrollmentRejectsOtherCallersAndSponsors() public {
        trust.enrollEnterpriseIdentity(address(sponsor));
        trust.enrollEnterpriseIdentity(address(newSponsorController));

        try sponsor.cancelSponsoredEnrollment(trust, address(sponsor), address(agent)) {
            revert("cancelled a proposal that does not exist");
        } catch {}

        sponsor.proposeSponsoredEnrollment(trust, address(sponsor), address(agent));

        // Not the DID controller of the named sponsor.
        try attacker.cancelSponsoredEnrollment(trust, address(sponsor), address(agent)) {
            revert("non-controller cancelled the proposal");
        } catch {}
        // Controller of another sponsor: sponsor mismatch.
        try newSponsorController.cancelSponsoredEnrollment(
            trust, address(newSponsorController), address(agent)
        ) {
            revert("another sponsor cancelled the proposal");
        } catch {}
        require(trust.pendingSponsor(address(agent)) == address(sponsor), "proposal changed");

        agent.acceptSponsoredEnrollment(trust, address(agent));
        try sponsor.cancelSponsoredEnrollment(trust, address(sponsor), address(agent)) {
            revert("cancelled an accepted enrollment");
        } catch {}
        require(trust.isActive(address(agent)), "accepted agent affected by cancel");
    }

    function testLifecycleControlsRejectOutsidersAndUnrelatedSponsors() public {
        _enrollSponsoredAgent();
        trust.enrollEnterpriseIdentity(address(newSponsorController));

        try attacker.suspendIdentity(trust, address(agent)) {
            revert("non-governance suspended an identity");
        } catch {}
        try attacker.revokeIdentity(trust, address(agent)) {
            revert("non-governance revoked an identity");
        } catch {}
        try newSponsorController.suspendSponsoredAgent(
            trust, address(newSponsorController), address(agent)
        ) {
            revert("unrelated sponsor suspended the agent");
        } catch {}
        try newSponsorController.revokeSponsoredAgent(
            trust, address(newSponsorController), address(agent)
        ) {
            revert("unrelated sponsor revoked the agent");
        } catch {}
        require(trust.isActive(address(agent)), "agent affected by rejected calls");

        trust.suspendIdentity(address(agent));
        try attacker.reactivateIdentity(trust, address(agent)) {
            revert("non-governance reactivated an identity");
        } catch {}
        require(!trust.isActive(address(agent)), "agent reactivated by outsider");
    }

}
