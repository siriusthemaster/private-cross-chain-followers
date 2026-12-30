
// SPDX-License-Identifier: MIT

pragma solidity ^0.8.25;

/// @title Groth16 verifier template.
/// @notice Supports verifying Groth16 proofs over BLS12-381 using EIP-2537 precompiles.
/// @dev Requires solc >= 0.8.25 (or >= 0.8.24 with --evm-version cancun) for mcopy,
/// and EIP-2537 precompiles (Pectra/Prague) at runtime.
contract Verifier {

    /// Some of the provided public input values are larger than the field modulus.
    /// @dev Public input elements are not automatically reduced, as this is can be
    /// a dangerous source of bugs.
    error PublicInputNotInField();

    /// The proof is invalid.
    /// @dev This can mean that provided Groth16 proof points are not on their
    /// curves, that pairing equation fails, or that the proof is not for the
    /// provided public input.
    error ProofInvalid();
    /// The commitment is invalid
    /// @dev This can mean that provided commitment points and/or proof of knowledge are not on their
    /// curves, that pairing equation fails, or that the commitment and/or proof of knowledge is not for the
    /// commitment key.
    error CommitmentInvalid();

    // Addresses of precompiles
    uint256 constant PRECOMPILE_MODEXP = 0x05;
    uint256 constant PRECOMPILE_BLS12_G1ADD = 0x0b;
    uint256 constant PRECOMPILE_BLS12_G1MSM = 0x0c;
    uint256 constant PRECOMPILE_BLS12_PAIR = 0x0f;

    // BLS12-381 scalar field Fr order R.
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    // Groth16 alpha point in G1
    uint256 constant ALPHA_X_HI = 2155894564078591872595222487281636444;
    uint256 constant ALPHA_X_LO = 9241773639361626869278688798040184075788898348346937218366939755271024444245;
    uint256 constant ALPHA_Y_HI = 29163067460379354957445740680813398105;
    uint256 constant ALPHA_Y_LO = 64177121781157848403174340957708520706187868125418539972646185516174216398806;

    // Groth16 beta point in G2 (negated)
    uint256 constant BETA_NEG_X_0_HI = 3489709931884608476155917535777651230;
    uint256 constant BETA_NEG_X_0_LO = 95249590714323737282211189524462649917880640672993804117999216867079572579431;
    uint256 constant BETA_NEG_X_1_HI = 34442989673155054363151818934651289028;
    uint256 constant BETA_NEG_X_1_LO = 17749540945665427545641133426075410471791199033759182146506459215718498515616;
    uint256 constant BETA_NEG_Y_0_HI = 4302711792490607286897468838904366323;
    uint256 constant BETA_NEG_Y_0_LO = 5725576666362822886562884226076984757090922818108481453166871995076325999080;
    uint256 constant BETA_NEG_Y_1_HI = 10472574864379556756283444429446532612;
    uint256 constant BETA_NEG_Y_1_LO = 6611327080211690552525737677739055637075402984707081486480812750562746169444;

    // Groth16 gamma point in G2 (negated)
    uint256 constant GAMMA_NEG_X_0_HI = 15607374948358493735065152767899830167;
    uint256 constant GAMMA_NEG_X_0_LO = 79383302465357988620624251709069855224749115687326831996613532190783195260781;
    uint256 constant GAMMA_NEG_X_1_HI = 4679789276879809450139394435601700900;
    uint256 constant GAMMA_NEG_X_1_LO = 61508985536363902071995515400215356681046506978814902678510452291411565954005;
    uint256 constant GAMMA_NEG_Y_0_HI = 456877798394107624859915305072742804;
    uint256 constant GAMMA_NEG_Y_0_LO = 77384941960505478631363522132916722040510501100352242598357460840344880923655;
    uint256 constant GAMMA_NEG_Y_1_HI = 20317652284650086260258386404960878619;
    uint256 constant GAMMA_NEG_Y_1_LO = 44287634089857180315294548803697426455466139959142895614265418679899654121515;

    // Groth16 delta point in G2 (negated)
    uint256 constant DELTA_NEG_X_0_HI = 30505890250627335582137433873732776843;
    uint256 constant DELTA_NEG_X_0_LO = 14303331965906597871589097202507129979819793789216411087153188209701160598628;
    uint256 constant DELTA_NEG_X_1_HI = 208570532337600235456112591982332641;
    uint256 constant DELTA_NEG_X_1_LO = 2461796604767056145758441270939433225984412951022792014124105997137509120793;
    uint256 constant DELTA_NEG_Y_0_HI = 30939584813379548685877028808061606845;
    uint256 constant DELTA_NEG_Y_0_LO = 39685081819218575282854049539475622155691486088646922192745047843228654578455;
    uint256 constant DELTA_NEG_Y_1_HI = 1930105635735757242890689187609092697;
    uint256 constant DELTA_NEG_Y_1_LO = 87437415082460666097238739261024005234339386536357312317169808617294114227565;
    // Pedersen G point in G2
    uint256 constant PEDERSEN_G_X_0_HI = 13676306294756374748094275062718527096;
    uint256 constant PEDERSEN_G_X_0_LO = 67535444292747104815665159736699759611869748724843894477559921933934205820466;
    uint256 constant PEDERSEN_G_X_1_HI = 22601659358152038588250311372549874103;
    uint256 constant PEDERSEN_G_X_1_LO = 7946362912775703761978770276278636109067142492920359150060862182437151906067;
    uint256 constant PEDERSEN_G_Y_0_HI = 5801441516770392893461728493666925628;
    uint256 constant PEDERSEN_G_Y_0_LO = 63625048585052546136058560771205444326152309847662325985928168488544853264589;
    uint256 constant PEDERSEN_G_Y_1_HI = 30706450915283362743368261211777927788;
    uint256 constant PEDERSEN_G_Y_1_LO = 106924475362029657347576612459758889707192836941114434717919982717876994121510;

    // Pedersen GSigmaNeg point in G2
    uint256 constant PEDERSEN_GSIGMANEG_X_0_HI = 29047398156431408077185623088150396708;
    uint256 constant PEDERSEN_GSIGMANEG_X_0_LO = 97785511791331810593563213986629338374965765661980737120563240362060404278018;
    uint256 constant PEDERSEN_GSIGMANEG_X_1_HI = 29841530679975766564789231408087158495;
    uint256 constant PEDERSEN_GSIGMANEG_X_1_LO = 62090187515080030638035912449473593961366861949331162858627788203750089998581;
    uint256 constant PEDERSEN_GSIGMANEG_Y_0_HI = 28128899893989963777214661622624023138;
    uint256 constant PEDERSEN_GSIGMANEG_Y_0_LO = 19838117176812562658080898018174025302315626535745786688005344007173716914944;
    uint256 constant PEDERSEN_GSIGMANEG_Y_1_HI = 21165609455050666443938911813339707123;
    uint256 constant PEDERSEN_GSIGMANEG_Y_1_LO = 37915796164114982660019018511162851855135934314857181648892708116207979488793;

    // Constant and public input points
    uint256 constant CONSTANT_X_HI = 13191136457050356903362808910374959754;
    uint256 constant CONSTANT_X_LO = 9681275418339636055166610333865618847071870803455003526342078576753546782961;
    uint256 constant CONSTANT_Y_HI = 27351484064635130758228607336813908874;
    uint256 constant CONSTANT_Y_LO = 75446979154016739959165580983127240768423340643474230812514250680058695316140;
    uint256 constant PUB_0_X_HI = 24475815278594876345461172825585093795;
    uint256 constant PUB_0_X_LO = 112201085044789446539826662125069434152818918972699461377898276989024061342663;
    uint256 constant PUB_0_Y_HI = 12933203005609007331709333886927176379;
    uint256 constant PUB_0_Y_LO = 79373117438292758840086593587154982235788651877305898854839285488756921046328;
    uint256 constant PUB_1_X_HI = 31750783785626974456860352901006346697;
    uint256 constant PUB_1_X_LO = 44041403081119498413467232972869922584559657187878681838961728588287623810038;
    uint256 constant PUB_1_Y_HI = 23682904818646132574459546856236511635;
    uint256 constant PUB_1_Y_LO = 85154429095374520435699279466518045872850111544947916316431928534451590572681;
    uint256 constant PUB_2_X_HI = 25113538642234300323520498939474529978;
    uint256 constant PUB_2_X_LO = 32387857813989809157267556531053274915448383361861737106142333110043058171484;
    uint256 constant PUB_2_Y_HI = 9157137084732604793192983682453340750;
    uint256 constant PUB_2_Y_LO = 16624821171870383248539405457346355268835151414716916580538456804170198297030;
    uint256 constant PUB_3_X_HI = 14574096585017217772874810511948030781;
    uint256 constant PUB_3_X_LO = 53231172096899807817575588005257046531050894740597300638342774183188293441807;
    uint256 constant PUB_3_Y_HI = 31557710260444067670750634028258552774;
    uint256 constant PUB_3_Y_LO = 59003368506609675874834881782348611124669270537117281131631766604609152378691;
    uint256 constant PUB_4_X_HI = 27180105098257636312695153168400025052;
    uint256 constant PUB_4_X_LO = 39014141002283467327416290103208970211322684652793194845349594120290461241210;
    uint256 constant PUB_4_Y_HI = 28466472418498605783801113816402430262;
    uint256 constant PUB_4_Y_LO = 101367483256053271808409924806147152166623635624806676811179594201556983539931;
    uint256 constant PUB_5_X_HI = 32017093177436112057020650288591215689;
    uint256 constant PUB_5_X_LO = 32195453935188087021178821017087918687527862636704291278050008224539014468288;
    uint256 constant PUB_5_Y_HI = 21834820813415668850677284881789168489;
    uint256 constant PUB_5_Y_LO = 102522314852585621906999949096267384169976209351473725471213022969845998585734;
    uint256 constant PUB_6_X_HI = 1268792902056379847106334135073415734;
    uint256 constant PUB_6_X_LO = 86597313453286797805128604367400613122292274067059572415736902571293916914653;
    uint256 constant PUB_6_Y_HI = 24263485404949244679362704063313228148;
    uint256 constant PUB_6_Y_LO = 18600516040831785229429247386541954756406916029365820241880221665473259824138;
    uint256 constant PUB_7_X_HI = 2615398465426270305909592968471258928;
    uint256 constant PUB_7_X_LO = 40923889397390786211342608535327103162410602978584476365528346284808561941825;
    uint256 constant PUB_7_Y_HI = 10160505216294228967192677512584696216;
    uint256 constant PUB_7_Y_LO = 64892929693690284056103908764423347184613234878502176734554221394214114129527;
    uint256 constant PUB_8_X_HI = 5649838097636406348679843105094965359;
    uint256 constant PUB_8_X_LO = 98882853619505145010738764435402503988260985608926809365020216797529331044844;
    uint256 constant PUB_8_Y_HI = 6666077437828816141851853255744586451;
    uint256 constant PUB_8_Y_LO = 34561812997137841707309689371369054640785131485677748819121686236979194748266;
    uint256 constant PUB_9_X_HI = 987324177221825991934928920094399879;
    uint256 constant PUB_9_X_LO = 75546735133826796273369378018197629250371780594234426336933429822462855911966;
    uint256 constant PUB_9_Y_HI = 15822593543830468689434523519297724095;
    uint256 constant PUB_9_Y_LO = 98393863350988185254242902425743950434089313361987415819048842568568356778502;
    uint256 constant PUB_10_X_HI = 5220401475393208683304576044721066851;
    uint256 constant PUB_10_X_LO = 35568055624386065613881430003410388628327648141202909296398809427555620114858;
    uint256 constant PUB_10_Y_HI = 29285569513397479606274753741458945012;
    uint256 constant PUB_10_Y_LO = 78823772676472637635137419205592342724555306653302376538631246301307274846204;
    uint256 constant PUB_11_X_HI = 2255958340558124376936912759104541266;
    uint256 constant PUB_11_X_LO = 22275129793915992537932147373046979910315202650743270681239459616484680910357;
    uint256 constant PUB_11_Y_HI = 1243892112250323361654822535550701594;
    uint256 constant PUB_11_Y_LO = 97535068409418621280764611017557776981184183293587807507422749439358519901167;
    uint256 constant PUB_12_X_HI = 6146557393537001304216326317740808635;
    uint256 constant PUB_12_X_LO = 108899642012963501351276822888771788527104593828302247119945593804511592364858;
    uint256 constant PUB_12_Y_HI = 32662309328004140413815257779616555644;
    uint256 constant PUB_12_Y_LO = 95160806415906000342706227621819073845598576804024715469564908439230346011009;
    uint256 constant PUB_13_X_HI = 25802814498002741409382245990957203396;
    uint256 constant PUB_13_X_LO = 41047534653863882814036807726392158481472809735972734792654671240924751416797;
    uint256 constant PUB_13_Y_HI = 10782789445332753788985148782025092401;
    uint256 constant PUB_13_Y_LO = 41047200572474495064044520990845390515612359414784053349163089645845039847180;
    uint256 constant PUB_14_X_HI = 20738376555922978134450890753267401015;
    uint256 constant PUB_14_X_LO = 3875531373874083063122980203706260100416860980206252951282395528558778808084;
    uint256 constant PUB_14_Y_HI = 12222173126035684051599098792160223593;
    uint256 constant PUB_14_Y_LO = 86090276541094469721958926615367735835663086596423137017732354280118494610054;
    uint256 constant PUB_15_X_HI = 29849793373106163223981358230139670691;
    uint256 constant PUB_15_X_LO = 47126671776900700527369644477297636587614875922544469762631490790947596016957;
    uint256 constant PUB_15_Y_HI = 6555352278321639833924228729908317815;
    uint256 constant PUB_15_Y_LO = 33221849264758330765148525879300730078939418046389670496892621728718626116386;
    uint256 constant PUB_16_X_HI = 13561101162924733431178461585469877942;
    uint256 constant PUB_16_X_LO = 49194586215467771966666826511960923622878864204606845600777197845294874686075;
    uint256 constant PUB_16_Y_HI = 1360604116587342704846862540368490283;
    uint256 constant PUB_16_Y_LO = 113769945421793486761275134549825016915462543081273728914559945570554640748264;
    uint256 constant PUB_17_X_HI = 15456265318017305750106816242732092633;
    uint256 constant PUB_17_X_LO = 19310829438418963046281058188230104670597120381833063669489641376688301962562;
    uint256 constant PUB_17_Y_HI = 23852679267063293665286491538308124269;
    uint256 constant PUB_17_Y_LO = 28425315817438630346938753187861581653542055190405667410817865717325573737034;

    /// Compute the public input linear combination.
    /// @notice Uses BLS12-381 G1 MSM precompile (EIP-2537) for efficient computation.
    /// @notice Computes the multi-scalar-multiplication of the public input
    /// elements and the verification key including the constant term.
    /// @param input The public inputs. These are elements of the scalar field Fr.
    /// @param publicCommitments public inputs generated from pedersen commitments.
    /// @param commitments The Pedersen commitments from the proof (padded to 128 bytes each).
    /// @return x_hi The high part of the X coordinate of the resulting G1 point.
    /// @return x_lo The low part of the X coordinate.
    /// @return y_hi The high part of the Y coordinate.
    /// @return y_lo The low part of the Y coordinate.
    function publicInputMSM(
        uint256[17] calldata input,
        uint256[1] memory publicCommitments,
        uint256[4] memory commitments
    )
    internal view returns (uint256 x_hi, uint256 x_lo, uint256 y_hi, uint256 y_lo) {
        // The addition buffer holds the fixed point followed by the result of the MSM.
        bool success = true;
        assembly ("memory-safe") {
            let f := mload(0x40)
            mstore(f, CONSTANT_X_HI)
            mstore(add(f, 0x20), CONSTANT_X_LO)
            mstore(add(f, 0x40), CONSTANT_Y_HI)
            mstore(add(f, 0x60), CONSTANT_Y_LO)
            let terms := add(f, 0x80)
            let s
            // Element 0: PUB_0
            mstore(add(terms, 0x0), PUB_0_X_HI)
            mstore(add(terms, 0x20), PUB_0_X_LO)
            mstore(add(terms, 0x40), PUB_0_Y_HI)
            mstore(add(terms, 0x60), PUB_0_Y_LO)
            s := calldataload(input)
            mstore(add(terms, 0x80), s)
            success := and(success, lt(s, R))
            // Element 1: PUB_1
            mstore(add(terms, 0xa0), PUB_1_X_HI)
            mstore(add(terms, 0xc0), PUB_1_X_LO)
            mstore(add(terms, 0xe0), PUB_1_Y_HI)
            mstore(add(terms, 0x100), PUB_1_Y_LO)
            s := calldataload(add(input, 0x20))
            mstore(add(terms, 0x120), s)
            success := and(success, lt(s, R))
            // Element 2: PUB_2
            mstore(add(terms, 0x140), PUB_2_X_HI)
            mstore(add(terms, 0x160), PUB_2_X_LO)
            mstore(add(terms, 0x180), PUB_2_Y_HI)
            mstore(add(terms, 0x1a0), PUB_2_Y_LO)
            s := calldataload(add(input, 0x40))
            mstore(add(terms, 0x1c0), s)
            success := and(success, lt(s, R))
            // Element 3: PUB_3
            mstore(add(terms, 0x1e0), PUB_3_X_HI)
            mstore(add(terms, 0x200), PUB_3_X_LO)
            mstore(add(terms, 0x220), PUB_3_Y_HI)
            mstore(add(terms, 0x240), PUB_3_Y_LO)
            s := calldataload(add(input, 0x60))
            mstore(add(terms, 0x260), s)
            success := and(success, lt(s, R))
            // Element 4: PUB_4
            mstore(add(terms, 0x280), PUB_4_X_HI)
            mstore(add(terms, 0x2a0), PUB_4_X_LO)
            mstore(add(terms, 0x2c0), PUB_4_Y_HI)
            mstore(add(terms, 0x2e0), PUB_4_Y_LO)
            s := calldataload(add(input, 0x80))
            mstore(add(terms, 0x300), s)
            success := and(success, lt(s, R))
            // Element 5: PUB_5
            mstore(add(terms, 0x320), PUB_5_X_HI)
            mstore(add(terms, 0x340), PUB_5_X_LO)
            mstore(add(terms, 0x360), PUB_5_Y_HI)
            mstore(add(terms, 0x380), PUB_5_Y_LO)
            s := calldataload(add(input, 0xa0))
            mstore(add(terms, 0x3a0), s)
            success := and(success, lt(s, R))
            // Element 6: PUB_6
            mstore(add(terms, 0x3c0), PUB_6_X_HI)
            mstore(add(terms, 0x3e0), PUB_6_X_LO)
            mstore(add(terms, 0x400), PUB_6_Y_HI)
            mstore(add(terms, 0x420), PUB_6_Y_LO)
            s := calldataload(add(input, 0xc0))
            mstore(add(terms, 0x440), s)
            success := and(success, lt(s, R))
            // Element 7: PUB_7
            mstore(add(terms, 0x460), PUB_7_X_HI)
            mstore(add(terms, 0x480), PUB_7_X_LO)
            mstore(add(terms, 0x4a0), PUB_7_Y_HI)
            mstore(add(terms, 0x4c0), PUB_7_Y_LO)
            s := calldataload(add(input, 0xe0))
            mstore(add(terms, 0x4e0), s)
            success := and(success, lt(s, R))
            // Element 8: PUB_8
            mstore(add(terms, 0x500), PUB_8_X_HI)
            mstore(add(terms, 0x520), PUB_8_X_LO)
            mstore(add(terms, 0x540), PUB_8_Y_HI)
            mstore(add(terms, 0x560), PUB_8_Y_LO)
            s := calldataload(add(input, 0x100))
            mstore(add(terms, 0x580), s)
            success := and(success, lt(s, R))
            // Element 9: PUB_9
            mstore(add(terms, 0x5a0), PUB_9_X_HI)
            mstore(add(terms, 0x5c0), PUB_9_X_LO)
            mstore(add(terms, 0x5e0), PUB_9_Y_HI)
            mstore(add(terms, 0x600), PUB_9_Y_LO)
            s := calldataload(add(input, 0x120))
            mstore(add(terms, 0x620), s)
            success := and(success, lt(s, R))
            // Element 10: PUB_10
            mstore(add(terms, 0x640), PUB_10_X_HI)
            mstore(add(terms, 0x660), PUB_10_X_LO)
            mstore(add(terms, 0x680), PUB_10_Y_HI)
            mstore(add(terms, 0x6a0), PUB_10_Y_LO)
            s := calldataload(add(input, 0x140))
            mstore(add(terms, 0x6c0), s)
            success := and(success, lt(s, R))
            // Element 11: PUB_11
            mstore(add(terms, 0x6e0), PUB_11_X_HI)
            mstore(add(terms, 0x700), PUB_11_X_LO)
            mstore(add(terms, 0x720), PUB_11_Y_HI)
            mstore(add(terms, 0x740), PUB_11_Y_LO)
            s := calldataload(add(input, 0x160))
            mstore(add(terms, 0x760), s)
            success := and(success, lt(s, R))
            // Element 12: PUB_12
            mstore(add(terms, 0x780), PUB_12_X_HI)
            mstore(add(terms, 0x7a0), PUB_12_X_LO)
            mstore(add(terms, 0x7c0), PUB_12_Y_HI)
            mstore(add(terms, 0x7e0), PUB_12_Y_LO)
            s := calldataload(add(input, 0x180))
            mstore(add(terms, 0x800), s)
            success := and(success, lt(s, R))
            // Element 13: PUB_13
            mstore(add(terms, 0x820), PUB_13_X_HI)
            mstore(add(terms, 0x840), PUB_13_X_LO)
            mstore(add(terms, 0x860), PUB_13_Y_HI)
            mstore(add(terms, 0x880), PUB_13_Y_LO)
            s := calldataload(add(input, 0x1a0))
            mstore(add(terms, 0x8a0), s)
            success := and(success, lt(s, R))
            // Element 14: PUB_14
            mstore(add(terms, 0x8c0), PUB_14_X_HI)
            mstore(add(terms, 0x8e0), PUB_14_X_LO)
            mstore(add(terms, 0x900), PUB_14_Y_HI)
            mstore(add(terms, 0x920), PUB_14_Y_LO)
            s := calldataload(add(input, 0x1c0))
            mstore(add(terms, 0x940), s)
            success := and(success, lt(s, R))
            // Element 15: PUB_15
            mstore(add(terms, 0x960), PUB_15_X_HI)
            mstore(add(terms, 0x980), PUB_15_X_LO)
            mstore(add(terms, 0x9a0), PUB_15_Y_HI)
            mstore(add(terms, 0x9c0), PUB_15_Y_LO)
            s := calldataload(add(input, 0x1e0))
            mstore(add(terms, 0x9e0), s)
            success := and(success, lt(s, R))
            // Element 16: PUB_16
            mstore(add(terms, 0xa00), PUB_16_X_HI)
            mstore(add(terms, 0xa20), PUB_16_X_LO)
            mstore(add(terms, 0xa40), PUB_16_Y_HI)
            mstore(add(terms, 0xa60), PUB_16_Y_LO)
            s := calldataload(add(input, 0x200))
            mstore(add(terms, 0xa80), s)
            success := and(success, lt(s, R))
            // Element 17: PUB_17
            mstore(add(terms, 0xaa0), PUB_17_X_HI)
            mstore(add(terms, 0xac0), PUB_17_X_LO)
            mstore(add(terms, 0xae0), PUB_17_Y_HI)
            mstore(add(terms, 0xb00), PUB_17_Y_LO)
            s := mload(publicCommitments)
            mstore(add(terms, 0xb20), s)
            success := and(success, lt(s, R))

            success := and(success, staticcall(gas(), PRECOMPILE_BLS12_G1MSM, terms, 0xb40, terms, 0x80))
            success := and(success, eq(returndatasize(), 0x80))
            success := and(success, staticcall(gas(), PRECOMPILE_BLS12_G1ADD, f, 0x100, f, 0x80))
            success := and(success, eq(returndatasize(), 0x80))
            // verifyProof has already subgroup-checked this commitment in the Pedersen pairing.
            mcopy(add(f, 0x80), commitments, 0x80)
            success := and(success, staticcall(gas(), PRECOMPILE_BLS12_G1ADD, f, 0x100, f, 0x80))
            success := and(success, eq(returndatasize(), 0x80))

            x_hi := mload(f)
            x_lo := mload(add(f, 0x20))
            y_hi := mload(add(f, 0x40))
            y_lo := mload(add(f, 0x60))
        }
        if (!success) {
            // Either Public input not in field, or verification key invalid.
            // We assume the contract is correctly generated, so the verification key is valid.
            revert PublicInputNotInField();
        }
    }

    /// Verify an uncompressed Groth16 proof.
    /// @notice Reverts with InvalidProof if the proof is invalid or
    /// with PublicInputNotInField the public input is not reduced.
    /// @notice There is no return value. If the function does not revert, the
    /// proof was successfully verified.
    /// @param proof the serialized proof, containing Ar (96 bytes G1), Bs (192 bytes G2),
    /// Krs (96 bytes G1) = 384 bytes total.
    /// Followed by commitments (1 × 96 bytes G1) and commitmentPok (96 bytes G1).
    /// @param input the public input field elements in the scalar field Fr.
    /// Elements must be reduced.
    function verifyProof(
        bytes calldata proof,
        uint256[17] calldata input
    ) public view {
        require(proof.length == 576, "invalid proof length");
        // Load commitment points and compute public commitment hashes
        uint256[1] memory publicCommitments;
        uint256[4] memory commitments;

        // Load commitment points from proof (padded to 128 bytes each in memory).
        // Translate canonical gnark infinity (0x40 || 0^95) to EIP-2537 all-zeros
        // and reject unflagged all-zeros, while leaving raw calldata untouched for hashing.
        bool commitmentValid = true;
        assembly ("memory-safe") {
            function decodeG1(dst, src) -> ok {
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let rest := or(w1, w2)
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                mstore(dst, shr(128, w0))
                mstore(add(dst, 0x20), or(shl(128, w0), shr(128, w1)))
                mstore(add(dst, 0x40), shr(128, shl(128, w1)))
                mstore(add(dst, 0x60), w2)
            }
            // Commitment 0: decode canonical 96-byte G1 from calldata into 128-byte EIP-2537 slot
            commitmentValid := and(commitmentValid, decodeG1(add(commitments, 0x0), add(proof.offset, 0x180)))
        }
        if (!commitmentValid) {
            revert CommitmentInvalid();
        }

        // Compute public commitment hashes
        uint256[] memory publicAndCommitmentCommitted;

        // Hash: keccak256(commitment_raw_bytes || publicAndCommitmentCommitted) % R
        // The commitment raw bytes are 96 bytes from calldata
        {
            bytes memory hashInput = abi.encodePacked(
                proof[384:480],
                publicAndCommitmentCommitted
            );
            publicCommitments[0] = uint256(keccak256(hashInput)) % R;
        }

        // Verify Pedersen commitments
        bool success;
        assembly ("memory-safe") {
            function decodeG1(dst, src) -> ok {
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let rest := or(w1, w2)
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                mstore(dst, shr(128, w0))
                mstore(add(dst, 0x20), or(shl(128, w0), shr(128, w1)))
                mstore(add(dst, 0x40), shr(128, shl(128, w1)))
                mstore(add(dst, 0x60), w2)
            }

            let f := mload(0x40)

            // Pair 0: e(commitment, GSigmaNeg)
            // Load commitment G1 point (already padded in commitments memory)
            mcopy(f, commitments, 0x80)
            // GSigmaNeg G2 point
            mstore(add(f, 0x80), PEDERSEN_GSIGMANEG_X_0_HI)
            mstore(add(f, 0xa0), PEDERSEN_GSIGMANEG_X_0_LO)
            mstore(add(f, 0xc0), PEDERSEN_GSIGMANEG_X_1_HI)
            mstore(add(f, 0xe0), PEDERSEN_GSIGMANEG_X_1_LO)
            mstore(add(f, 0x100), PEDERSEN_GSIGMANEG_Y_0_HI)
            mstore(add(f, 0x120), PEDERSEN_GSIGMANEG_Y_0_LO)
            mstore(add(f, 0x140), PEDERSEN_GSIGMANEG_Y_1_HI)
            mstore(add(f, 0x160), PEDERSEN_GSIGMANEG_Y_1_LO)

            // Pair 1: e(Pok, G)
            // Decode canonical 96-byte PoK from proof calldata (at offset after commitments)
            success := decodeG1(add(f, 0x180), add(proof.offset, 0x1e0))
            // G point
            mstore(add(f, 0x200), PEDERSEN_G_X_0_HI)
            mstore(add(f, 0x220), PEDERSEN_G_X_0_LO)
            mstore(add(f, 0x240), PEDERSEN_G_X_1_HI)
            mstore(add(f, 0x260), PEDERSEN_G_X_1_LO)
            mstore(add(f, 0x280), PEDERSEN_G_Y_0_HI)
            mstore(add(f, 0x2a0), PEDERSEN_G_Y_0_LO)
            mstore(add(f, 0x2c0), PEDERSEN_G_Y_1_HI)
            mstore(add(f, 0x2e0), PEDERSEN_G_Y_1_LO)

            // BLS12_PAIR: 2 pairs × 384 bytes = 768 bytes
            if success {
                success := staticcall(gas(), PRECOMPILE_BLS12_PAIR, f, 0x300, f, 0x20)
                success := and(success, and(eq(returndatasize(), 0x20), eq(mload(f), 1)))
            }
        }
        if (!success) {
            revert CommitmentInvalid();
        }

        (uint256 Lx_hi, uint256 Lx_lo, uint256 Ly_hi, uint256 Ly_lo) = publicInputMSM(
            input,
            publicCommitments,
            commitments
        );

        // Verify the Groth16 pairing equation:
        // e(A, B) · e(C, -δ) · e(α, -β) · e(L_pub, -γ) = 1
        //
        // Pairing input: 4 pairs × (G1[128] + G2[256]) = 4 × 384 = 1536 bytes
        assembly ("memory-safe") {
            function decodeG1(dst, src) -> ok {
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let rest := or(w1, w2)
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                mstore(dst, shr(128, w0))
                mstore(add(dst, 0x20), or(shl(128, w0), shr(128, w1)))
                mstore(add(dst, 0x40), shr(128, shl(128, w1)))
                mstore(add(dst, 0x60), w2)
            }
            function decodeG2(dst, src) -> ok {
                // gnark-crypto serializes G2 as (X.A1, X.A0, Y.A1, Y.A0);
                // EIP-2537 expects (X.A0, X.A1, Y.A0, Y.A1). Check canonical
                // infinity (0x40 || 0^191) and reject unflagged all-zeros before reordering.
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let w3 := calldataload(add(src, 0x60))
                let w4 := calldataload(add(src, 0x80))
                let w5 := calldataload(add(src, 0xa0))
                let rest := or(or(w1, w2), or(w3, or(w4, w5)))
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                // X.A0
                mstore(dst, shr(128, shl(128, w1)))
                mstore(add(dst, 0x20), w2)
                // X.A1
                mstore(add(dst, 0x40), shr(128, w0))
                mstore(add(dst, 0x60), or(shl(128, w0), shr(128, w1)))
                // Y.A0
                mstore(add(dst, 0x80), shr(128, shl(128, w4)))
                mstore(add(dst, 0xa0), w5)
                // Y.A1
                mstore(add(dst, 0xc0), shr(128, w3))
                mstore(add(dst, 0xe0), or(shl(128, w3), shr(128, w4)))
            }

            let f := mload(0x40)

            // Pair 0: e(A, B)
            // A (G1): 96 bytes at proof offset 0x00
            success := decodeG1(f, proof.offset)
            // B (G2): 192 bytes at proof offset 0x60
            success := and(success, decodeG2(add(f, 0x80), add(proof.offset, 0x60)))

            // Pair 1: e(C, -δ)
            // C (G1): 96 bytes at proof offset 0x120
            success := and(success, decodeG1(add(f, 0x180), add(proof.offset, 0x120)))
            // -δ (constant G2)
            mstore(add(f, 0x200), DELTA_NEG_X_0_HI)
            mstore(add(f, 0x220), DELTA_NEG_X_0_LO)
            mstore(add(f, 0x240), DELTA_NEG_X_1_HI)
            mstore(add(f, 0x260), DELTA_NEG_X_1_LO)
            mstore(add(f, 0x280), DELTA_NEG_Y_0_HI)
            mstore(add(f, 0x2a0), DELTA_NEG_Y_0_LO)
            mstore(add(f, 0x2c0), DELTA_NEG_Y_1_HI)
            mstore(add(f, 0x2e0), DELTA_NEG_Y_1_LO)

            // Pair 2: e(α, -β)
            mstore(add(f, 0x300), ALPHA_X_HI)
            mstore(add(f, 0x320), ALPHA_X_LO)
            mstore(add(f, 0x340), ALPHA_Y_HI)
            mstore(add(f, 0x360), ALPHA_Y_LO)
            mstore(add(f, 0x380), BETA_NEG_X_0_HI)
            mstore(add(f, 0x3a0), BETA_NEG_X_0_LO)
            mstore(add(f, 0x3c0), BETA_NEG_X_1_HI)
            mstore(add(f, 0x3e0), BETA_NEG_X_1_LO)
            mstore(add(f, 0x400), BETA_NEG_Y_0_HI)
            mstore(add(f, 0x420), BETA_NEG_Y_0_LO)
            mstore(add(f, 0x440), BETA_NEG_Y_1_HI)
            mstore(add(f, 0x460), BETA_NEG_Y_1_LO)

            // Pair 3: e(L_pub, -γ)
            mstore(add(f, 0x480), Lx_hi)
            mstore(add(f, 0x4a0), Lx_lo)
            mstore(add(f, 0x4c0), Ly_hi)
            mstore(add(f, 0x4e0), Ly_lo)
            mstore(add(f, 0x500), GAMMA_NEG_X_0_HI)
            mstore(add(f, 0x520), GAMMA_NEG_X_0_LO)
            mstore(add(f, 0x540), GAMMA_NEG_X_1_HI)
            mstore(add(f, 0x560), GAMMA_NEG_X_1_LO)
            mstore(add(f, 0x580), GAMMA_NEG_Y_0_HI)
            mstore(add(f, 0x5a0), GAMMA_NEG_Y_0_LO)
            mstore(add(f, 0x5c0), GAMMA_NEG_Y_1_HI)
            mstore(add(f, 0x5e0), GAMMA_NEG_Y_1_LO)

            // BLS12_PAIR: 4 pairs × 384 bytes = 1536 bytes
            if success {
                success := staticcall(gas(), PRECOMPILE_BLS12_PAIR, f, 0x600, f, 0x20)
                success := and(success, and(eq(returndatasize(), 0x20), eq(mload(f), 1)))
            }
        }
        if (!success) {
            // Either proof or verification key invalid.
            // We assume the contract is correctly generated, so the verification key is valid.
            revert ProofInvalid();
        }
    }
}
